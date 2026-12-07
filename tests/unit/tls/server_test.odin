package tls

import "core:bytes"
import "core:crypto"
import "core:crypto/ecdh"
import "core:crypto/rsa"
import "core:crypto/x25519"
import "core:crypto/x509"
import "core:fmt"
import "core:mem"
import "core:sys/posix"
import "core:testing"
import "core:time"

Owner_Test_Audit :: struct {
	backing:                      mem.Allocator,
	calls, fail_at, delta:        int,
	error_with_grant:             bool,
	live, peak, requested, freed: int,
	dirty, bad_free:              bool,
	pointers:                     [3]rawptr,
	sizes:                        [3]int,
}

owner_test_allocator_proc :: proc(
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
	a := cast(^Owner_Test_Audit)data
	#partial switch mode {
	case .Alloc:
		a.calls += 1
		a.requested += size
		if a.calls == a.fail_at {
			return nil, .Out_Of_Memory
		}
		grant_size := size + a.delta
		grant, error := a.backing.procedure(a.backing.data, .Alloc, grant_size, alignment, nil, 0, loc)
		if error != nil {
			return grant, error
		}
		for &b in grant {b = 0xa5}
		for i in 0 ..< len(a.pointers) {
			if a.pointers[i] == nil {
				a.pointers[i], a.sizes[i] = raw_data(grant), len(grant)
				break
			}
		}
		a.live += len(grant)
		a.peak = max(a.peak, a.live)
		return grant, .Out_Of_Memory if a.error_with_grant else .None
	case .Free:
		found := false
		for i in 0 ..< len(a.pointers) {
			if a.pointers[i] == old && old != nil {
				found = true
				if a.sizes[i] != old_size {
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

owner_test_allocator :: proc(a: ^Owner_Test_Audit) -> mem.Allocator {return {owner_test_allocator_proc, a}}

owner_test_ready :: proc(t: ^testing.T, o: ^Server_Handshake, a: ^Owner_Test_Audit, wire: []u8) {
	testing.expect_value(t, engine_server_handshake_init(o, SERVER_HANDSHAKE_DEFAULT_CONFIG, owner_test_allocator(a)), nil)
	n, status, e := engine_server_handshake_feed(o, .Initial, wire)
	testing.expect_value(t, n, len(wire))
	testing.expect_value(t, status, .Need_Event_Drain)
	testing.expect_value(t, e, nil)
	event, _ := engine_server_handshake_peek(o)
	testing.expect_value(t, event.kind, .Peer_Parameters)
	testing.expect_value(t, engine_server_handshake_accept(o, event.id), nil)
}

owner_test_clean :: proc(t: ^testing.T, a: ^Owner_Test_Audit) {
	testing.expect_value(t, a.live, 0)
	testing.expect(t, !a.dirty && !a.bad_free)
}

@(test)
server_owner_admission_and_address_identity :: proc(t: ^testing.T) {
	o: Server_Handshake
	testing.expect(t, size_of(o) <= 4096)
	fmt.printf(
		"recordless owner=%d event=%d fixed bytes; CH cap=%d scratch=%d\n",
		size_of(o),
		size_of(Server_Handshake_Event),
		SERVER_CLIENT_HELLO_MAX_WIRE,
		SERVER_HANDSHAKE_OUTPUT_CAP,
	)
	testing.expect_value(
		t,
		engine_server_handshake_init(nil, SERVER_HANDSHAKE_DEFAULT_CONFIG, context.allocator),
		.Invalid_Owner,
	)
	for config in ([]Server_Handshake_Config {
			{44, 128, nil, nil, .Compatible, nil},
			{65537, 128, nil, nil, .Compatible, nil},
			{65536, 0, nil, nil, .Compatible, nil},
			{65536, 129, nil, nil, .Compatible, nil},
		}) {
		testing.expect_value(t, engine_server_handshake_init(&o, config, context.allocator), .Invalid_Config)
		testing.expect(t, o._self == nil)
	}
	testing.expect_value(t, engine_server_handshake_init(&o, SERVER_HANDSHAKE_DEFAULT_CONFIG, {}), .Invalid_Config)
	testing.expect_value(t, engine_server_handshake_init(&o, SERVER_HANDSHAKE_DEFAULT_CONFIG, mem.nil_allocator()), nil)
	testing.expect_value(
		t,
		engine_server_handshake_init(&o, SERVER_HANDSHAKE_DEFAULT_CONFIG, context.allocator),
		.Invalid_State,
	)
	alias := o
	_, _, e := engine_server_handshake_feed(&alias, .Initial, nil)
	testing.expect_value(t, e, .Invalid_Owner)
	testing.expect_value(t, engine_server_handshake_destroy(&alias), .Invalid_Owner)
	testing.expect_value(t, engine_server_handshake_destroy(&o), nil)
	testing.expect_value(t, engine_server_handshake_destroy(&o), nil)
	testing.expect_value(
		t,
		engine_server_handshake_init(&o, SERVER_HANDSHAKE_DEFAULT_CONFIG, context.allocator),
		.Invalid_State,
	)
}

@(test)
server_owner_fragmentation_borrows_and_suffix :: proc(t: ^testing.T) {
	// Existing fixture decoder avoids any production dependency on test helpers.
	wire := transmute([]u8)#load("../../tests/testdata/tls/server_go_client_hello.wire")
	for split in 0 ..= len(wire) {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		testing.expect_value(
			t,
			engine_server_handshake_init(&o, SERVER_HANDSHAKE_DEFAULT_CONFIG, owner_test_allocator(&a)),
			nil,
		)
		prefix := make([]u8, split)
		copy(prefix, wire[:split])
		n, _, e := engine_server_handshake_feed(&o, .Initial, prefix)
		for &b in prefix {b = 0xdd}; delete(prefix)
		testing.expect_value(t, n, split)
		testing.expect_value(t, e, nil)
		if split < len(wire) {
			// Overwrite and free the remaining caller input after feed returns.
			input := make([]u8, len(wire) - split + 3)
			copy(input, wire[split:])
			input[len(input) - 1] = 0xff
			consumed, status, feed_error := engine_server_handshake_feed(&o, .Initial, input)
			testing.expect_value(t, consumed, len(wire) - split)
			testing.expect_value(t, status, .Need_Event_Drain)
			testing.expect_value(t, feed_error, nil)
			for &b in input {b = 0xcc}; delete(input)
		}
		event, _ := engine_server_handshake_peek(&o)
		testing.expect_value(t, event.kind, .Peer_Parameters)
		testing.expect_value(t, string(event.peer.server_name), "fixture.invalid")
		digest := transcript_snapshot(&o._transcript)
		for _ in 0 ..< 3 {
			peek, _ := engine_server_handshake_peek(&o)
			testing.expect_value(t, peek.id, event.id)
			testing.expect(t, raw_data(peek.peer.server_name) == raw_data(event.peer.server_name))
			consumed, status, _ := engine_server_handshake_feed(&o, .Handshake, ([]u8){20, 0, 0, 32})
			testing.expect_value(t, consumed, 0)
			testing.expect_value(t, status, .Need_Event_Drain)
		}
		testing.expect_value(t, engine_server_handshake_accept(&o, event.id + 1), .Invalid_Event)
		testing.expect_value(t, transcript_snapshot(&o._transcript), digest)
		testing.expect_value(t, engine_server_handshake_accept(&o, event.id), nil)
		testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .Invalid_Event)
		_, status, _ := engine_server_handshake_feed(&o, .Initial, ([]u8){1})
		testing.expect_value(t, status, .Await_Flight)
		testing.expect_value(t, a.calls, 1)
		testing.expect_value(t, a.peak, len(wire))
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
}

@(test)
server_owner_single_byte_and_limits :: proc(t: ^testing.T) {
	wire := transmute([]u8)#load("../../tests/testdata/tls/server_openssl_client_hello.wire")
	a := Owner_Test_Audit {
		backing = context.allocator,
	}
	o: Server_Handshake
	config := Server_Handshake_Config{len(wire), 128, nil, nil, .Compatible, nil}
	engine_server_handshake_init(&o, config, owner_test_allocator(&a))
	for i in 0 ..< len(wire) {
		n, status, e := engine_server_handshake_feed(&o, .Initial, wire[i:i + 1])
		testing.expect_value(t, n, 1)
		testing.expect_value(t, e, nil)
		testing.expect_value(t, status, .Need_Event_Drain if i == len(wire) - 1 else .Need_Input)
	}
	engine_server_handshake_destroy(&o)
	owner_test_clean(t, &a)
	for header in ([][]u8{([]u8){1, 1, 0, 0}, ([]u8){1, 0, 0, 0}, ([]u8){2, 0, 1, 0}}) {
		b := Owner_Test_Audit {
			backing = context.allocator,
		}
		p: Server_Handshake
		engine_server_handshake_init(&p, config, owner_test_allocator(&b))
		n, status, e := engine_server_handshake_feed(&p, .Initial, header)
		testing.expect(t, e == .Limit_Exceeded || e == .Malformed_Message)
		testing.expect_value(t, status, .Terminal)
		testing.expect(t, n == 4 || n == 1)
		testing.expect_value(t, b.calls, 0)
		engine_server_handshake_destroy(&p)
		owner_test_clean(t, &b)
	}
	p: Server_Handshake
	b := Owner_Test_Audit {
		backing = context.allocator,
	}
	engine_server_handshake_init(&p, {len(wire) - 1, 128, nil, nil, .Compatible, nil}, owner_test_allocator(&b))
	n, _, e := engine_server_handshake_feed(&p, .Initial, wire)
	testing.expect_value(t, n, 4)
	testing.expect_value(t, e, .Limit_Exceeded)
	testing.expect_value(t, b.calls, 0)
	engine_server_handshake_destroy(&p)
}

@(test)
server_owner_events_order_and_exact_hash :: proc(t: ^testing.T) {
	wire := transmute([]u8)#load("../../tests/testdata/tls/server_go_client_hello.wire")
	a := Owner_Test_Audit {
		backing = context.allocator,
	}
	o: Server_Handshake
	owner_test_ready(t, &o, &a, wire)
	defer engine_server_handshake_destroy(&o)
	before := transcript_snapshot(&o._transcript)
	testing.expect_value(t, server_handshake_publish(&o, {kind = .Complete}), .Invalid_Event)
	bytes := []u8{2, 0, 0, 2, 0x12, 0x34}
	testing.expect_value(
		t,
		server_handshake_publish(&o, {kind = .Handshake_Bytes, level = .Initial, bytes = bytes}),
		nil,
	)
	event, _ := engine_server_handshake_peek(&o)
	bytes[4] = 0xee
	testing.expect_value(t, event.bytes[4], u8(0x12))
	testing.expect_value(t, transcript_snapshot(&o._transcript), before)
	testing.expect_value(t, server_handshake_publish(&o, {kind = .Complete}), .Invalid_State)
	testing.expect_value(t, engine_server_handshake_accept(&o, event.id + 1), .Invalid_Event)
	testing.expect_value(t, engine_server_handshake_accept(&o, event.id), nil)
	want := o._transcript
	transcript_init(&want)
	transcript_update(&want, wire)
	transcript_update(&want, ([]u8){2, 0, 0, 2, 0x12, 0x34})
	testing.expect_value(t, transcript_snapshot(&o._transcript), transcript_snapshot(&want))
	testing.expect(t, mem.check_zero(o._output))
	for direction in ([]Server_Handshake_Direction{.Read, .Write}) {
		secret: [32]u8
		for &v in secret[:] {v = 0x77}
		testing.expect_value(
			t,
			server_handshake_publish(
				&o,
				{
					kind = .Traffic_Secret,
					level = .Handshake,
					direction = direction,
					cipher = .TLS_AES_128_GCM_SHA256,
					secret = secret[:],
				},
			),
			nil,
		)
		key, _ := engine_server_handshake_peek(&o)
		testing.expect(t, key.id > event.id)
		testing.expect_value(t, key.direction, direction)
		for &v in secret[:] {v = 0}
		testing.expect_value(t, key.secret[0], u8(0x77))
		testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .Invalid_Event)
		testing.expect_value(t, key.secret[0], u8(0x77))
		testing.expect_value(t, engine_server_handshake_accept(&o, key.id), nil)
		testing.expect(t, mem.check_zero(o._secret[:]))
	}
	stats, _ := engine_server_handshake_stats(&o)
	testing.expect_value(t, stats.live_bytes, len(wire) + 2048)
	testing.expect_value(t, stats.peak_bytes, a.peak)
	testing.expect_value(t, stats.requested_bytes, a.requested)
	engine_server_handshake_destroy(&o)
	owner_test_clean(t, &a)
}

@(test)
server_owner_pending_event_cancellation :: proc(t: ^testing.T) {
	wire := transmute([]u8)#load("../../tests/testdata/tls/server_go_client_hello.wire")
	for kind in ([]Server_Handshake_Event_Kind{.Peer_Parameters, .Handshake_Bytes, .Traffic_Secret, .Fatal}) {
		for destroy in ([]bool{false, true}) {
			a := Owner_Test_Audit {
				backing = context.allocator,
			}
			o: Server_Handshake
			engine_server_handshake_init(&o, SERVER_HANDSHAKE_DEFAULT_CONFIG, owner_test_allocator(&a))
			engine_server_handshake_feed(&o, .Initial, wire)
			if kind != .Peer_Parameters {
				event, _ := engine_server_handshake_peek(&o)
				engine_server_handshake_accept(&o, event.id)
				secret: [32]u8
				secret[0] = 0x77
				if kind == .Fatal {
					server_handshake_fail(&o, .Unsupported_Offer)
				} else {
					testing.expect_value(
						t,
						server_handshake_publish(
							&o,
							{
								kind = kind,
								level = .Handshake,
								cipher = .TLS_AES_128_GCM_SHA256,
								bytes = ([]u8){11, 0, 0, 0},
								secret = secret[:],
							},
						),
						nil,
					)
				}
			}
			event, _ := engine_server_handshake_peek(&o)
			testing.expect_value(t, event.kind, kind)
			if destroy {
				engine_server_handshake_destroy(&o)
			} else {
				engine_server_handshake_abort(&o)
			}
			testing.expect(
				t,
				mem.check_zero(o._secret[:]) && mem.check_zero_ptr(&o._transcript, size_of(o._transcript)),
			)
			testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .Invalid_Event)
			for _ in 0 ..< 3 {engine_server_handshake_abort(&o); engine_server_handshake_destroy(&o)}
			owner_test_clean(t, &a)
		}
	}
}

@(test)
server_owner_allocator_failures_and_abnormal_grants :: proc(t: ^testing.T) {
	wire := transmute([]u8)#load("../../tests/testdata/tls/server_go_client_hello.wire")
	for fail_at in 1 ..= 2 {
		a := Owner_Test_Audit {
			backing = context.allocator,
			fail_at = fail_at,
		}
		o: Server_Handshake
		engine_server_handshake_init(&o, SERVER_HANDSHAKE_DEFAULT_CONFIG, owner_test_allocator(&a))
		n, status, e := engine_server_handshake_feed(&o, .Initial, wire)
		if fail_at == 1 {
			testing.expect_value(t, n, 4)
			testing.expect_value(t, status, .Terminal)
			testing.expect_value(t, e, .Allocation_Refused)
		} else {
			event, _ := engine_server_handshake_peek(&o)
			engine_server_handshake_accept(&o, event.id)
			testing.expect_value(
				t,
				server_handshake_publish(&o, {kind = .Handshake_Bytes, bytes = ([]u8){2, 0, 0, 0}}),
				.Allocation_Refused,
			)
		}
		fatal, _ := engine_server_handshake_peek(&o)
		testing.expect_value(t, fatal.kind, .Fatal)
		testing.expect_value(t, fatal.error, .Allocation_Refused)
		testing.expect_value(t, engine_server_handshake_accept(&o, fatal.id), nil)
		_, terminal, _ := engine_server_handshake_feed(&o, .Initial, wire)
		testing.expect_value(t, terminal, .Terminal)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
	for delta in ([]int{-1, 0, 17}) {
		for with_error in ([]bool{false, true}) {
			if delta == 0 && !with_error {
				continue
			}
			a := Owner_Test_Audit {
				backing          = context.allocator,
				delta            = delta,
				error_with_grant = with_error,
			}
			o: Server_Handshake
			engine_server_handshake_init(&o, SERVER_HANDSHAKE_DEFAULT_CONFIG, owner_test_allocator(&a))
			_, _, e := engine_server_handshake_feed(&o, .Initial, wire)
			testing.expect_value(t, e, .Allocation_Refused)
			engine_server_handshake_destroy(&o)
			owner_test_clean(t, &a)
			testing.expect_value(t, a.freed, 1)
		}
	}
}

@(test)
server_owner_wrong_level_partial_cancel_and_borrowed_der :: proc(t: ^testing.T) {
	wire := transmute([]u8)#load("../../tests/testdata/tls/server_go_client_hello.wire")
	for split in 0 ..< len(wire) {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		engine_server_handshake_init(&o, SERVER_HANDSHAKE_DEFAULT_CONFIG, owner_test_allocator(&a))
		engine_server_handshake_feed(&o, .Initial, wire[:split])
		n, _, e := engine_server_handshake_feed(&o, .Handshake, wire[split:])
		testing.expect_value(t, n, 0)
		testing.expect_value(t, e, .Wrong_Level)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
	a := Owner_Test_Audit {
		backing = context.allocator,
	}
	o: Server_Handshake
	owner_test_ready(t, &o, &a, wire)
	der := []u8{11, 0, 0, 0}
	testing.expect_value(
		t,
		server_handshake_publish(&o, {kind = .Handshake_Bytes, level = .Handshake, bytes = der}, true),
		nil,
	)
	event, _ := engine_server_handshake_peek(&o)
	testing.expect(t, raw_data(event.bytes) == raw_data(der))
	testing.expect_value(t, a.calls, 1)
	engine_server_handshake_abort(&o)
	testing.expect_value(t, der[0], u8(11)) // Shared immutable DER must never be erased.
	engine_server_handshake_destroy(&o)
	owner_test_clean(t, &a)
}

@(test)
server_owner_hard_caps_and_identity_exhaustion :: proc(t: ^testing.T) {
	storage := make([]u8, 65536)
	defer delete(storage)
	padding := make([]u8, 65536)
	defer delete(padding)
	share := hello_test_share()
	extensions := hello_test_extensions(share[:])
	initial := hello_test_wire(storage, extensions[:])
	extensions[4].data = padding[:65536 - len(initial) + 1]
	wire := hello_test_wire(storage, extensions[:])
	testing.expect_value(t, len(wire), 65536)
	a := Owner_Test_Audit {
		backing = context.allocator,
	}
	o: Server_Handshake
	owner_test_ready(t, &o, &a, wire)
	output: [2049]u8
	output[0] = 11
	testing.expect_value(
		t,
		server_handshake_publish(&o, {kind = .Handshake_Bytes, level = .Handshake, bytes = output[:]}),
		.Invalid_Event,
	)
	testing.expect_value(t, a.calls, 1)
	testing.expect_value(
		t,
		server_handshake_publish(&o, {kind = .Handshake_Bytes, level = .Handshake, bytes = output[:2048]}),
		nil,
	)
	event, _ := engine_server_handshake_peek(&o)
	testing.expect_value(t, len(event.bytes), 2048)
	testing.expect_value(t, engine_server_handshake_accept(&o, event.id), nil)
	stats, _ := engine_server_handshake_stats(&o)
	testing.expect_value(t, stats.peak_bytes, 67584)
	testing.expect_value(t, stats.requested_bytes, 67584)
	fmt.printf(
		"recordless max CH+scratch: requested=%d peak=%d live=%d bytes, allocations=%d\n",
		stats.requested_bytes,
		stats.peak_bytes,
		stats.live_bytes,
		stats.allocation_attempts,
	)
	o._next_id = max(u64)
	testing.expect_value(
		t,
		server_handshake_publish(&o, {kind = .Handshake_Bytes, bytes = ([]u8){2, 0, 0, 0}}),
		.Event_Identity_Exhausted,
	)
	_, status, e := engine_server_handshake_feed(&o, .Initial, wire)
	testing.expect_value(t, status, .Terminal)
	testing.expect_value(t, e, .Event_Identity_Exhausted)
	engine_server_handshake_destroy(&o)
	owner_test_clean(t, &a)
}

@(test)
server_owner_output_grant_failures_and_rejected_events :: proc(t: ^testing.T) {
	wire := transmute([]u8)#load("../../tests/testdata/tls/server_go_client_hello.wire")
	for delta in ([]int{-1, 0, 17}) {
		for with_error in ([]bool{false, true}) {
			if delta == 0 && !with_error {
				continue
			}
			a := Owner_Test_Audit {
				backing = context.allocator,
			}
			o: Server_Handshake
			owner_test_ready(t, &o, &a, wire)
			a.delta, a.error_with_grant = delta, with_error
			testing.expect_value(
				t,
				server_handshake_publish(&o, {kind = .Handshake_Bytes, bytes = ([]u8){2, 0, 0, 0}}),
				.Allocation_Refused,
			)
			engine_server_handshake_destroy(&o)
			owner_test_clean(t, &a)
			testing.expect_value(t, a.freed, 2)
		}
	}
	a := Owner_Test_Audit {
		backing = context.allocator,
	}
	o: Server_Handshake
	owner_test_ready(t, &o, &a, wire)
	for event in ([]Server_Handshake_Event {
			{kind = .None},
			{kind = .Fatal},
			{kind = .Peer_Parameters},
			{kind = .Handshake_Bytes},
			{kind = .Handshake_Bytes, level = .Application, bytes = ([]u8){1}},
			{kind = .Traffic_Secret, secret = ([]u8){1}},
		}) {
		testing.expect_value(t, server_handshake_publish(&o, event), .Invalid_Event)
	}
	testing.expect_value(t, a.calls, 1)
	engine_server_handshake_destroy(&o)
	owner_test_clean(t, &a)
}

Hello_Test_Extension :: struct {
	kind: u16,
	data: []u8,
}

hello_test_wire :: proc(dst: []u8, extensions: []Hello_Test_Extension, session: []u8 = nil) -> []u8 {
	at := 4
	hello_put_u16(dst, &at, 0x0303)
	for i in 0 ..< 32 {dst[at + i] = u8(i)}
	at += 32
	dst[at] = u8(len(session))
	at += 1
	copy(dst[at:], session)
	at += len(session)
	hello_put_u16(dst, &at, 4)
	hello_put_u16(dst, &at, 0x0a0a) // GREASE cipher.
	hello_put_u16(dst, &at, 0x1301)
	dst[at], dst[at + 1] = 1, 0
	at += 2
	extensions_at := at
	at += 2
	for extension in extensions {
		hello_put_u16(dst, &at, extension.kind)
		hello_put_u16(dst, &at, u16(len(extension.data)))
		copy(dst[at:], extension.data)
		at += len(extension.data)
	}
	x := extensions_at
	hello_put_u16(dst, &x, u16(at - extensions_at - 2))
	body := at - 4
	dst[0], dst[1], dst[2], dst[3] = 1, u8(body >> 16), u8(body >> 8), u8(body)
	return dst[:at]
}

hello_test_versions := [?]u8{4, 0x7a, 0x7a, 3, 4}

hello_test_groups := [?]u8{0, 4, 0x1a, 0x1a, 0, 0x1d}

hello_test_signatures := [?]u8{0, 4, 0x2a, 0x2a, 8, 4}

hello_test_unknown := [?]u8{0xff}

hello_test_extensions :: proc(share: []u8) -> [5]Hello_Test_Extension {
	return {
		{43, hello_test_versions[:]},
		{10, hello_test_groups[:]},
		{13, hello_test_signatures[:]},
		{51, share},
		{0xaaaa, hello_test_unknown[:]},
	}
}

hello_test_share :: proc() -> [38]u8 {
	share: [38]u8
	share[0], share[1], share[2], share[3], share[4], share[5] = 0, 36, 0, 0x1d, 0, 32
	for i in 6 ..< 38 {share[i] = u8(i)}
	return share
}

@(test)
server_client_hello_borrow_and_conservative_selection :: proc(t: ^testing.T) {
	storage: [1024]u8
	share := hello_test_share()
	exts := hello_test_extensions(share[:])
	wire := hello_test_wire(storage[:], exts[:], ([]u8){1, 2, 3})
	// Any allocator call during decoding/negotiation would panic.
	old := context.allocator
	context.allocator = mem.panic_allocator()
	hello, status := server_client_hello_decode(wire)
	selection, negotiation := server_client_hello_negotiate(hello)
	context.allocator = old
	testing.expect_value(t, status, .None)
	testing.expect_value(t, negotiation, .None)
	testing.expect_value(t, selection.version, u16(0x0304))
	testing.expect_value(t, len(hello.session_id), 3)
	testing.expect_value(t, len(selection.peer_key_share), 32)
	testing.expect(t, raw_data(hello.wire) == raw_data(wire))
	testing.expect(t, raw_data(selection.peer_key_share) >= raw_data(wire))
	// Every prefix is final-message malformed, while the independent header
	// probe accepts complete framing and ignores any coalesced body suffix.
	for split in 0 ..< len(wire) {
		_, bad := server_client_hello_decode(wire[:split])
		testing.expect_value(t, bad, .Malformed)
		_, probe := server_client_hello_size(wire[:split])
		if split < 4 {
			testing.expect_value(t, probe, .Need_Input)
		} else {
			testing.expect_value(t, probe, .None)
		}
	}
	storage[len(wire)] = 1
	_, trailing := server_client_hello_decode(storage[:len(wire) + 1])
	testing.expect_value(t, trailing, .Malformed)
	_, cap := server_client_hello_size(([]u8){1, 0xff, 0xff, 0xff})
	testing.expect_value(t, cap, .Limit)
	_, bound := server_client_hello_decode(wire, {max_wire_bytes = len(wire) - 1, max_extensions = 128})
	testing.expect_value(t, bound, .Limit)
	_, entries := server_client_hello_decode(wire, {max_wire_bytes = 65536, max_extensions = 4})
	testing.expect_value(t, entries, .Limit)
}

@(test)
server_client_hello_vectors_duplicates_and_retry :: proc(t: ^testing.T) {
	storage: [1024]u8
	share := hello_test_share()
	exts := hello_test_extensions(share[:])
	for index in 0 ..< len(exts) {
		original := exts[index]
		// Every recognized vector's length is checked, even if unsupported
		// values are mixed into the list. Unknown contents remain opaque.
		if index < 4 {
			bad: [64]u8
			copy(bad[:], original.data)
			bad[0] = 0xff
			exts[index].data = bad[:len(original.data)]
			_, status := server_client_hello_decode(hello_test_wire(storage[:], exts[:]))
			testing.expect_value(t, status, .Malformed)
		}
		exts[index] = original
	}
	exts[4] = exts[0]
	_, duplicate := server_client_hello_decode(hello_test_wire(storage[:], exts[:]))
	testing.expect_value(t, duplicate, .Malformed)
	exts[4] = {0xaaaa, ([]u8){1}}
	exts[3].data = ([]u8){0, 0}
	hello, ok := server_client_hello_decode(hello_test_wire(storage[:], exts[:]))
	testing.expect_value(t, ok, .None)
	_, retry := server_client_hello_negotiate(hello)
	testing.expect_value(t, retry, .Retry_Required)
	_, missing_share := server_client_hello_decode(hello_test_wire(storage[:], exts[:3]))
	testing.expect_value(t, missing_share, .Malformed)
	exts[0].data = ([]u8){2, 3, 3}
	_, version := server_client_hello_decode(hello_test_wire(storage[:], exts[:]))
	testing.expect_value(t, version, .Unsupported_Version)
}

@(test)
server_client_hello_opaque_alpn_sni_and_psk :: proc(t: ^testing.T) {
	storage: [2048]u8
	share := hello_test_share()
	base := hello_test_extensions(share[:])
	exts: [10]Hello_Test_Extension
	copy(exts[:], base[:])
	exts[5] = {16, ([]u8){0, 5, 2, 0, 0xff, 1, 'x'}}
	exts[6] = {0, ([]u8){0, 6, 0, 0, 3, 'a', '.', 'b'}}
	exts[7] = {45, ([]u8){1, 1}}
	exts[8] = {42, nil}
	psk: [44]u8
	psk[0], psk[1], psk[2], psk[3], psk[4] = 0, 7, 0, 1, 'x'
	psk[9], psk[10], psk[11] = 0, 33, 32
	exts[9] = {41, psk[:]}
	wire := hello_test_wire(storage[:], exts[:])
	old := context.allocator
	context.allocator = mem.nil_allocator()
	hello, status := server_client_hello_decode(wire)
	_, negotiation := server_client_hello_negotiate(hello)
	context.allocator = old
	testing.expect_value(t, status, .None)
	if status != .None {
		return
	}
	testing.expect_value(t, negotiation, .None)
	testing.expect(t, hello.early_data && hello.has_psk)
	testing.expect_value(t, hello.alpn_protocols[2], u8(0xff))
	testing.expect_value(t, string(hello.server_name), "a.b")
	// PSK must be last, binders match identities, early_data requires PSK.
	exts[8], exts[9] = exts[9], exts[8]
	_, not_last := server_client_hello_decode(hello_test_wire(storage[:], exts[:]))
	testing.expect_value(t, not_last, .Malformed)
	exts[8], exts[9] = exts[9], exts[8]
	psk[11] = 31
	_, binder := server_client_hello_decode(hello_test_wire(storage[:], exts[:]))
	testing.expect_value(t, binder, .Malformed)
	_, early := server_client_hello_decode(hello_test_wire(storage[:], exts[:9]))
	testing.expect_value(t, early, .Malformed)
	invalid_names := []string{"a.", "-a.b", "a..b", "127.0.0.1", "a:b"}
	for invalid in invalid_names {
		testing.expect(t, !server_hello_dns_name_valid(transmute([]u8)invalid))
	}
	name: [254]u8
	for &c in name[:] {c = 'a'}
	testing.expect(t, !server_hello_dns_name_valid(name[:]))
	testing.expect(t, server_hello_dns_name_valid(transmute([]u8)string("my_host._tcp.example")))
}

// RFC 6066 section 3 forbids a client to put an IP literal in host_name, but
// gives the server no duty to abort: a name that is not an ASCII DNS name is
// read as no SNI, so the default certificate answers and the host sees no
// name (Go and BoringSSL talk to such clients too). '_' is a name byte.
@(test)
server_reads_an_invalid_server_name_as_none :: proc(t: ^testing.T) {
	storage: [1024]u8
	for name in ([]string{"127.0.0.1", "::1", "[::1]", "a.", "a..b", "-a.b", "a b", "a\x00b"}) {
		hello, status := server_client_hello_decode(select_test_hello(storage[:], name, nil))
		testing.expectf(t, status == .None, "%q: %v", name, status)
		testing.expectf(t, len(hello.server_name) == 0, "%q read as %q", name, string(hello.server_name))
	}
	hello, status := server_client_hello_decode(select_test_hello(storage[:], "my_host.internal", nil))
	testing.expect_value(t, status, .None)
	testing.expect_value(t, string(hello.server_name), "my_host.internal")

	// The handshake goes on with the first certificate, as with no SNI.
	synthetic := select_test_certificate(
		#load("../../tests/testdata/credentials/rsa2048-valid.pem"),
		#load("../../tests/testdata/credentials/rsa2048.pem"),
	)
	defer certificate_destroy(synthetic)
	localhost := select_test_certificate(
		#load("../../tests/testdata/mtls/server.pem"),
		#load("../../tests/testdata/mtls/server-key.pem"),
	)
	defer certificate_destroy(localhost)
	a := Owner_Test_Audit {
		backing = context.allocator,
	}
	o: Server_Handshake
	owner_test_ready(t, &o, &a, select_test_hello(storage[:], "127.0.0.1", nil))
	testing.expect_value(t, len(o._hello.server_name), 0)
	selected := server_handshake_select_certificate(&o, []^Certificate{localhost, synthetic}, nil, nil)
	testing.expect(t, selected == localhost)
	testing.expect_value(t, engine_server_handshake_start_flight(&o, selected, time.from_nanoseconds(1790000000 * 1000000000)), nil)
	testing.expect(t, select_test_served(t, &o, localhost))
	engine_server_handshake_destroy(&o)
	owner_test_clean(t, &a)
}

@(test)
server_client_hello_independent_go_and_openssl :: proc(t: ^testing.T) {
	fixtures := []string {
		#load("../../tests/testdata/tls/server_go_client_hello.wire"),
		#load("../../tests/testdata/tls/server_openssl_client_hello.wire"),
	}
	for fixture in fixtures {
		wire := transmute([]u8)fixture
		hello, status := server_client_hello_decode(wire)
		testing.expect_value(t, status, .None)
		if status != .None {
			continue
		}
		selection, negotiation := server_client_hello_negotiate(hello)
		testing.expect_value(t, negotiation, .None)
		testing.expect_value(t, len(selection.peer_key_share), 32)
		testing.expect_value(t, string(hello.server_name), "fixture.invalid")
		testing.expect_value(t, len(hello.session_id), 32)
		// Model a caller's bounded copied-message accumulator at every split
		// and one byte at a time. The codec itself never owns partial storage.
		for split in 0 ..= len(wire) {
			copied: [1024]u8
			copy(copied[:], wire[:split])
			copy(copied[split:], wire[split:])
			_, assembled := server_client_hello_decode(copied[:len(wire)])
			testing.expect_value(t, assembled, .None)
		}
		copied: [1024]u8
		for value, i in wire {copied[i] = value}
		_, one_byte := server_client_hello_decode(copied[:len(wire)])
		testing.expect_value(t, one_byte, .None)
	}
}

@(test)
server_client_hello_limits_legacy_and_relationships :: proc(t: ^testing.T) {
	storage: [65537]u8
	padding: [65536]u8
	share := hello_test_share()
	base := hello_test_extensions(share[:])
	exts: [6]Hello_Test_Extension
	copy(exts[:], base[:])
	ordinary := len(hello_test_wire(storage[:], base[:]))
	exts[5] = {0xcccc, padding[:65536 - ordinary - 4]}
	wire := hello_test_wire(storage[:], exts[:])
	testing.expect_value(t, len(wire), 65536)
	_, exact := server_client_hello_decode(wire)
	testing.expect_value(t, exact, .None)
	exts[5].data = padding[:65537 - ordinary - 4]
	_, oversize := server_client_hello_decode(hello_test_wire(storage[:], exts[:]))
	testing.expect_value(t, oversize, .Limit)
	wire = hello_test_wire(storage[:], base[:])
	legacy_offsets := []int{38, 45}
	for at in legacy_offsets { 	// session length, compression length
		original := wire[at]
		wire[at] = 0xff
		_, bad := server_client_hello_decode(wire)
		testing.expect_value(t, bad, .Malformed)
		wire[at] = original
	}
	session: [33]u8
	_, long_session := server_client_hello_decode(hello_test_wire(storage[:], base[:], session[:]))
	testing.expect_value(t, long_session, .Malformed)
	// Duplicate and unoffered shares are malformed, even if not selected.
	duplicate: [74]u8
	duplicate[0], duplicate[1] = 0, 72
	copy(duplicate[2:], share[2:])
	copy(duplicate[38:], share[2:])
	base[3].data = duplicate[:]
	_, dup_share := server_client_hello_decode(hello_test_wire(storage[:], base[:]))
	testing.expect_value(t, dup_share, .Malformed)
	share[3] = 0x17
	base[3].data = share[:]
	_, unoffered := server_client_hello_decode(hello_test_wire(storage[:], base[:]))
	testing.expect_value(t, unoffered, .Malformed)
	// A well-framed PSK-only CH is parsed, but this full-handshake profile
	// cannot negotiate it. Signature presence is conditional on PSK absence.
	psk: [44]u8
	psk[0], psk[1], psk[2], psk[3], psk[4] = 0, 7, 0, 1, 'x'
	psk[9], psk[10], psk[11] = 0, 33, 32
	psk_only := []Hello_Test_Extension{{43, hello_test_versions[:]}, {45, ([]u8){1, 0}}, {41, psk[:]}}
	hello, parsed := server_client_hello_decode(hello_test_wire(storage[:], psk_only))
	testing.expect_value(t, parsed, .None)
	_, unsupported := server_client_hello_negotiate(hello)
	testing.expect_value(t, unsupported, .Unsupported)
	psk_only[1] = {42, nil}
	_, missing_modes := server_client_hello_decode(hello_test_wire(storage[:], psk_only))
	testing.expect_value(t, missing_modes, .Malformed)
	// Extension count is capped even for empty unknown extensions.
	many: [129]Hello_Test_Extension
	copy(many[:], base[:])
	share[3] = 0x1d
	for i in 5 ..< len(many) {many[i] = {u16(0x1000 + i), nil}}
	_, count_limit := server_client_hello_decode(hello_test_wire(storage[:], many[:]))
	testing.expect_value(t, count_limit, .Limit)
}

// RFC 8446 section 4.2.1, appendix D: supported_versions alone negotiates the
// version, so a ClientHello without TLS 1.3 there is refused with
// Unsupported_Version (protocol_version) before the checks of a TLS 1.3
// offer, and legacy_version only matters at SSL 3.0 or lower. Section 4.1.2:
// any compression but the one null method is Invalid_Compression
// (illegal_parameter).
@(test)
server_client_hello_versions_and_compression :: proc(t: ^testing.T) {
	storage: [1024]u8
	share := hello_test_share()
	base := hello_test_extensions(share[:])
	legacy := [?]struct {
		version:  u16,
		expected: Server_Hello_Codec_Status,
	}{{0x0301, .None}, {0x0302, .None}, {0xff03, .None}, {0x0300, .Unsupported_Version}, {0x0200, .Unsupported_Version}}
	for c in legacy {
		wire := hello_test_wire(storage[:], base[:])
		wire[4], wire[5] = u8(c.version >> 8), u8(c.version)
		_, status := server_client_hello_decode(wire)
		testing.expectf(t, status == c.expected, "%x: %v", c.version, status)
	}
	// A TLS 1.2 ClientHello: no supported_versions, supported_groups without
	// key_share; and one whose supported_versions lacks TLS 1.3.
	tls12 := []Hello_Test_Extension{{10, hello_test_groups[:]}, {13, hello_test_signatures[:]}}
	_, old := server_client_hello_decode(hello_test_wire(storage[:], tls12))
	testing.expect_value(t, old, Server_Hello_Codec_Status.Unsupported_Version)
	only12 := [?]u8{2, 3, 3}
	versions := []Hello_Test_Extension{{43, only12[:]}, {10, hello_test_groups[:]}, {13, hello_test_signatures[:]}}
	_, no13 := server_client_hello_decode(hello_test_wire(storage[:], versions))
	testing.expect_value(t, no13, Server_Hello_Codec_Status.Unsupported_Version)
	// Compression: the method byte, and two methods.
	wire := hello_test_wire(storage[:], base[:])
	testing.expect_value(t, wire[45], 1)
	wire[46] = 1
	_, method := server_client_hello_decode(wire)
	testing.expect_value(t, method, Server_Hello_Codec_Status.Invalid_Compression)
	wire[46] = 0
	two: [1025]u8
	copy(two[:45], wire[:45])
	two[45], two[46], two[47] = 2, 1, 0
	copy(two[48:], wire[47:])
	body := len(wire) + 1 - 4
	two[1], two[2], two[3] = u8(body >> 16), u8(body >> 8), u8(body)
	_, methods := server_client_hello_decode(two[:len(wire) + 1])
	testing.expect_value(t, methods, Server_Hello_Codec_Status.Invalid_Compression)
	// The version is judged first.
	tls12_wire := hello_test_wire(storage[:], tls12)
	tls12_wire[46] = 1
	_, both := server_client_hello_decode(tls12_wire)
	testing.expect_value(t, both, Server_Hello_Codec_Status.Unsupported_Version)

	// Through the handshake: each names its Hello_Error, and the facade the
	// alert; a legacy_version of 0x0301 beside supported_versions proceeds.
	for c in ([]struct {
			version:     u16,
			method:      u8,
			tls12:       bool,
			engine:      Error,
			facade:      Error,
		}{
			{0x0303, 0, true, Hello_Error.Unsupported_TLS_Version, Protocol_Error.Protocol_Version},
			{0x0300, 0, false, Hello_Error.Unsupported_TLS_Version, Protocol_Error.Protocol_Version},
			{0x0303, 1, false, Hello_Error.Invalid_Compression, Protocol_Error.Illegal_Parameter},
		}) {
		hello := hello_test_wire(storage[:], tls12 if c.tls12 else base[:])
		hello[4], hello[5] = u8(c.version >> 8), u8(c.version)
		hello[46] = c.method
		o: Server_Handshake
		testing.expect_value(t, engine_server_handshake_init(&o, SERVER_HANDSHAKE_DEFAULT_CONFIG, context.allocator), nil)
		_, status, e := engine_server_handshake_feed(&o, .Initial, hello)
		testing.expect_value(t, status, Server_Handshake_Status.Terminal)
		testing.expect_value(t, e, c.engine)
		testing.expect_value(t, server_handshake_error(e), c.facade)
		engine_server_handshake_destroy(&o)
	}
	{
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		hello := hello_test_wire(storage[:], base[:])
		hello[4], hello[5] = 3, 1
		owner_test_ready(t, &o, &a, hello)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
}

@(test)
server_client_hello_entry_caps_and_optional_offers :: proc(t: ^testing.T) {
	storage: [4096]u8
	share := hello_test_share()
	base := hello_test_extensions(share[:])
	many: [129]Hello_Test_Extension
	copy(many[:], base[:])
	for i in 5 ..< len(many) {many[i] = {u16(0x1000 + i), nil}}
	_, exact_extensions := server_client_hello_decode(hello_test_wire(storage[:], many[:128]))
	testing.expect_value(t, exact_extensions, .None)
	_, over_extensions := server_client_hello_decode(hello_test_wire(storage[:], many[:]))
	testing.expect_value(t, over_extensions, .Limit)

	// Check all 128 group/share entries, not just the selected final X25519.
	groups: [2 + 129 * 2]u8
	shares: [2 + 129 * 5 + 31]u8
	ga, sa := 2, 2
	for i in 0 ..< 128 {
		group := u16(0x2000 + i)
		length := 1
		if i == 127 {
			group = u16(Named_Group.X25519)
			length = 32
		}
		hello_put_u16(groups[:], &ga, group)
		hello_put_u16(shares[:], &sa, group)
		hello_put_u16(shares[:], &sa, u16(length))
		for j in 0 ..< length {shares[sa + j] = u8(j + 1)}
		sa += length
	}
	a := 0
	hello_put_u16(groups[:], &a, u16(ga - 2))
	a = 0
	hello_put_u16(shares[:], &a, u16(sa - 2))
	base[1].data, base[3].data = groups[:ga], shares[:sa]
	hello, exact_groups := server_client_hello_decode(hello_test_wire(storage[:], base[:]))
	testing.expect_value(t, exact_groups, .None)
	_, selection := server_client_hello_negotiate(hello)
	testing.expect_value(t, selection, .None)
	hello_put_u16(groups[:], &ga, 0x3000)
	a = 0
	hello_put_u16(groups[:], &a, u16(ga - 2))
	base[1].data = groups[:ga]
	_, over_groups := server_client_hello_decode(hello_test_wire(storage[:], base[:]))
	testing.expect_value(t, over_groups, .Limit)

	// Unknown future SNI types still count toward the bounded entry scan.
	names: [2 + 129 * 4]u8
	na := 2
	for i in 0 ..< 129 {
		names[na], names[na + 1], names[na + 2], names[na + 3] = u8(i), 0, 1, 'a'
		na += 4
	}
	base = hello_test_extensions(share[:])
	a = 0
	hello_put_u16(names[:], &a, 128 * 4)
	base[4] = {0, names[:2 + 128 * 4]}
	_, exact_names := server_client_hello_decode(hello_test_wire(storage[:], base[:]))
	testing.expect_value(t, exact_names, .None)
	a = 0
	hello_put_u16(names[:], &a, 129 * 4)
	base[4].data = names[:]
	_, over_names := server_client_hello_decode(hello_test_wire(storage[:], base[:]))
	testing.expect_value(t, over_names, .Limit)

	base = hello_test_extensions(share[:])
	exts: [7]Hello_Test_Extension
	copy(exts[:], base[:])
	exts[5] = {50, ([]u8){0, 2, 4, 1}}
	exts[6] = {57, ([]u8){0xff, 0, 1}}
	optional: Server_Hello_Codec_Status
	hello, optional = server_client_hello_decode(hello_test_wire(storage[:], exts[:]))
	testing.expect_value(t, optional, .None)
	testing.expect(t, server_hello_offer_contains(hello.signature_algorithms_cert, 0x0401))
	testing.expect(t, hello.has_quic_transport_parameters && len(hello.quic_transport_parameters) == 3)
	// Handshake scheme selection does not imply chain-signature admission.
	_, selection = server_client_hello_negotiate(hello)
	testing.expect_value(t, selection, .None)
	exts[5].data = ([]u8){0, 1, 4}
	_, bad_cert_vector := server_client_hello_decode(hello_test_wire(storage[:], exts[:]))
	testing.expect_value(t, bad_cert_vector, .Malformed)
	base[2].data = ([]u8){0, 2, 4, 1}
	hello, optional = server_client_hello_decode(hello_test_wire(storage[:], base[:]))
	testing.expect_value(t, optional, .None)
	_, selection = server_client_hello_negotiate(hello)
	testing.expect_value(t, selection, .Unsupported)
}

@(test)
server_client_hello_mutation_corpus_without_allocators :: proc(t: ^testing.T) {
	fixtures := []string {
		#load("../../tests/testdata/tls/server_go_client_hello.wire"),
		#load("../../tests/testdata/tls/server_openssl_client_hello.wire"),
	}
	count := 0
	{
		context.allocator = mem.panic_allocator()
		context.temp_allocator = mem.panic_allocator()
		for fixture in fixtures {
			storage: [1024]u8
			wire := storage[:len(fixture)]
			copy(wire, transmute([]u8)fixture)
			for at in 0 ..< len(wire) {
				original := wire[at]
				for value in 0 ..< 256 {
					wire[at] = u8(value)
					hello, status := server_client_hello_decode(wire)
					if status == .None {
						assert(raw_data(hello.wire) == raw_data(wire))
						selected, result := server_client_hello_negotiate(hello)
						if result == .None {
							assert(len(selected.peer_key_share) == 32)
							assert(server_hello_offer_contains(hello.versions, selected.version))
							assert(server_hello_offer_contains(hello.cipher_suites, u16(selected.cipher)))
							assert(server_hello_offer_contains(hello.groups, u16(selected.group)))
							assert(server_hello_offer_contains(hello.signature_algorithms, u16(selected.signature)))
						} else {
							assert(len(selected.peer_key_share) == 0)
						}
					} else {
						assert(len(hello.wire) == 0 && len(hello.versions) == 0 && len(hello.key_shares) == 0)
					}
					count += 1
				}
				wire[at] = original
			}
		}
	}
	testing.expect_value(t, count, (260 + 268) * 256)
}

parameters_test_hello :: proc(
	dst: []u8,
	names: []string,
	quic := false,
	params: []u8 = nil,
	session: []u8 = nil,
) -> []u8 {
	private: [32]u8
	private[0] = 91
	public: [32]u8
	x25519.scalarmult_basepoint(public[:], private[:])
	share := hello_test_share()
	copy(share[6:], public[:])
	base := hello_test_extensions(share[:])
	extensions: [8]Hello_Test_Extension
	copy(extensions[:], base[:])
	signatures := [4]u8{0, 2, 4, 1}
	extensions[5] = {50, signatures[:]}
	n := 6
	alpn: [33000]u8
	at := 2
	for name in names {alpn[at] = u8(len(name)); at += 1; copy(alpn[at:], name); at += len(name)}
	alpn[0], alpn[1] = u8((at - 2) >> 8), u8(at - 2)
	if len(names) > 0 {
		extensions[n] = {16, alpn[:at]}
		n += 1
	}
	if quic {
		extensions[n] = {57, params}
		n += 1
	}
	return hello_test_wire(dst, extensions[:n], session)
}

parameters_test_ready :: proc(t: ^testing.T, o: ^Server_Handshake, a: ^Owner_Test_Audit, wire: []u8) -> u64 {
	testing.expect_value(t, engine_server_handshake_init(o, SERVER_HANDSHAKE_DEFAULT_CONFIG, owner_test_allocator(a)), nil)
	n, _, e := engine_server_handshake_feed(o, .Initial, wire)
	testing.expect_value(t, n, len(wire))
	testing.expect_value(t, e, nil)
	event, _ := engine_server_handshake_peek(o)
	testing.expect_value(t, event.kind, .Peer_Parameters)
	return event.id
}

// RFC 7301 section 3.2: with no protocol in common "the server SHALL respond
// with a fatal 'no_application_protocol' alert". That includes the case Go
// lets through without ALPN, an h2-only server and an http/1.1-only client
// (Go issue 46310): async keeps the RFC's answer, decided 2026-12 (D2-35).
@(test)
server_h2_only_refuses_an_http1_only_client :: proc(t: ^testing.T) {
	a := Owner_Test_Audit {
		backing = context.allocator,
	}
	o: Server_Handshake
	storage: [2048]u8
	id := parameters_test_ready(t, &o, &a, parameters_test_hello(storage[:], []string{"http/1.1"}))
	failure := engine_server_handshake_select_parameters(&o, id, {next_protos = []string{"h2"}})
	testing.expect_value(t, failure, Error(Server_Handshake_Error.No_Common_Protocol))
	testing.expect_value(t, server_async_alert(failure), u8(Alert_Description.No_Application_Protocol))
	engine_server_handshake_destroy(&o)
	owner_test_clean(t, &a)
}

@(test)
server_parameters_policy_and_opaque_preference :: proc(t: ^testing.T) {
	for mode in 0 ..< 10 {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		storage: [2048]u8
		client := []string{"h2", "\x00\xff", "H2"}
		if mode == 2 || mode == 3 {
			client = nil
		}
		wire := parameters_test_hello(storage[:], client)
		id := parameters_test_ready(t, &o, &a, wire)
		config := Server_Handshake_Parameters_Config {
			next_protos = []string{"\x00\xff", "h2"},
		}
		want: Error
		if mode == 1 {
			config.next_protos = []string{"H2", "h2"}
		}
		if mode == 3 {
			config.require_alpn = true
			want = .No_Common_Protocol
		}
		if mode == 4 {
			config.next_protos = []string{"http/1.1"}
			want = .No_Common_Protocol
		}
		if mode == 5 {
			config.next_protos = nil
		} 	// Explicitly disabled extension support.
		if mode == 6 {
			config.next_protos = []string{"h2", "h2"}
			want = .Invalid_Config
		}
		if mode == 7 {
			config.next_protos = []string{""}
			want = .Invalid_Config
		}
		if mode == 8 {
			config.require_alpn = true
			config.next_protos = nil
			want = .Invalid_Config
		}
		if mode == 9 {
			config.quic_transport_parameters = []u8{1}
			want = .Invalid_Config
		}
		testing.expect_value(t, engine_server_handshake_select_parameters(&o, id + 1, config), .Invalid_Event)
		testing.expect_value(t, engine_server_handshake_select_parameters(&o, id, config), want)
		if want == nil {
			p, e := engine_server_handshake_parameters(&o)
			testing.expect_value(t, e, nil)
			expected := "\x00\xff"
			if mode == 1 {
				expected = "H2"
			}
			if mode == 2 || mode == 5 {
				expected = ""
			}
			testing.expect_value(t, string(p.alpn), expected)
			testing.expect(t, !p.authenticated)
			testing.expect_value(t, engine_server_handshake_select_parameters(&o, id, config), .Invalid_State)
		} else {
			event, _ := engine_server_handshake_peek(&o)
			testing.expect_value(t, event.kind, .Peer_Parameters if want == .Invalid_Config else .Fatal)
			_, e := engine_server_handshake_parameters(&o)
			testing.expect_value(t, e, .Invalid_State)
		}
		engine_server_handshake_abort(&o)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
}

@(test)
server_parameters_offer_validation_and_config_bounds :: proc(t: ^testing.T) {
	storage: [40000]u8
	for names in ([][]string{{"dup", "dup"}, {""}, {"a", "b", "a"}}) {
		_, status := server_client_hello_decode(parameters_test_hello(storage[:], names))
		testing.expect_value(t, status, .Malformed)
	}
	// The decoder caps peer list work at 128 opaque names; local preferences
	// reuse the existing 16-name / 1024 encoded-byte client policy.
	name_bytes: [129][3]u8
	names: [129]string
	for &name, i in names {name_bytes[i] = {u8(i), 0, 255}; name = string(name_bytes[i][:])}
	for count in ([]int{128, 129}) {
		_, status := server_client_hello_decode(parameters_test_hello(storage[:], names[:count]))
		testing.expect_value(t, status, .None if count == 128 else .Limit)
	}
	for mode in 0 ..< 6 {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		id := parameters_test_ready(t, &o, &a, parameters_test_hello(storage[:], []string{"x"}))
		list: [17]string
		buffers: [17][256]u8
		count := 16
		length := 1
		if mode == 1 {
			count = 17
		}
		if mode == 2 {
			count = 1
			length = 256
		}
		if mode == 3 {
			count = 1
			length = 255
		}
		if mode == 4 || mode == 5 {
			count = 4
			length = 255
		}
		if mode == 5 {
			count = 5
			length = 204
		}
		for &name, i in list {for &b in buffers[i][:] {b = u8(i + 1)}; name = string(buffers[i][:length])}
		config := Server_Handshake_Parameters_Config {
			next_protos = list[:count],
		}
		e := engine_server_handshake_select_parameters(&o, id, config)
		testing.expect_value(
			t,
			e,
			.Invalid_Config if mode == 1 || mode == 2 || mode == 5 else .No_Common_Protocol,
		)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
}

@(test)
server_parameters_quic_mode_limits_and_owned_storage :: proc(t: ^testing.T) {
	for mode in 0 ..< 10 {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		storage: [4096]u8
		peer, local: [1025]u8
		for &b, i in peer[:] {b = u8(i)}; for &b, i in local[:] {b = u8(255 - i)}
		name: [255]u8
		for &b in name[:] {b = 0xfe}
		names := []string{string(name[:])}
		if mode == 4 {
			names = nil
		}
		n := 1024
		if mode == 1 || mode == 2 {
			n = 1025
		}
		if mode == 8 {
			n = 0
		}
		session: []u8
		if mode == 5 {
			session = []u8{1}
		}
		wire := parameters_test_hello(storage[:], names, mode != 3, peer[:n], session)
		id := parameters_test_ready(t, &o, &a, wire)
		config := Server_Handshake_Parameters_Config {
			mode                      = .QUIC,
			next_protos            = []string{string(name[:])},
			quic_transport_parameters = local[:n],
		}
		if mode == 2 {
			config.quic_transport_parameters = local[:1024]
		}
		if mode == 6 {
			config.mode = .TCP
			config.quic_transport_parameters = nil
		}
		if mode == 7 {
			config.next_protos = []string{"other"}
		}
		if mode == 9 {
			a.fail_at = 2
		}
		want: Error
		if mode == 1 {
			want = .Invalid_Config
		}
		if mode == 2 {
			want = .Limit_Exceeded
		}
		if mode == 3 || mode == 5 {
			want = .Malformed_Message
		}
		if mode == 4 || mode == 7 {
			want = .No_Common_Protocol
		}
		if mode == 6 {
			want = .Unsupported_Offer
		}
		if mode == 9 {
			want = .Allocation_Refused
		}
		testing.expect_value(t, engine_server_handshake_select_parameters(&o, id, config), want)
		if want == nil {
			p, e := engine_server_handshake_parameters(&o)
			testing.expect_value(t, e, nil)
			testing.expect_value(t, len(p.alpn), 255)
			testing.expect_value(t, len(p.peer_quic), n)
			testing.expect_value(t, len(p.local_quic), n)
			testing.expect(t, !p.authenticated && p.mode == .QUIC)
			// Caller configuration and incoming buffer can change immediately.
			for &b in storage[:] {b = 0}; for &b in local[:] {b = 0}; for &b in name[:] {b = 0}
			testing.expect_value(t, p.alpn[0], u8(0xfe))
			if n > 0 {
				testing.expect_value(t, p.local_quic[0], u8(255))
				testing.expect_value(t, p.peer_quic[1], u8(1))
			}
			// Encoder output is exact and hashed only when accepted.
			before := transcript_snapshot(&o._transcript)
			testing.expect_value(t, server_parameters_extensions(&o), nil)
			event, _ := engine_server_handshake_peek(&o)
			testing.expect_value(t, event.kind, .Handshake_Bytes)
			testing.expect_value(t, len(event.bytes), 1296 if n == 1024 else 272)
			testing.expect_value(t, hello_u16(event.bytes, 6), u16(16))
			testing.expect_value(t, hello_u16(event.bytes, 268), u16(57))
			testing.expect_value(t, int(hello_u16(event.bytes, 270)), n)
			testing.expect_value(t, string(event.bytes[272:]), string(p.local_quic))
			testing.expect_value(t, transcript_snapshot(&o._transcript), before)
			expected := o._transcript
			transcript_update(&expected, event.bytes)
			testing.expect_value(t, engine_server_handshake_accept(&o, event.id), nil)
			testing.expect_value(t, transcript_snapshot(&o._transcript), transcript_snapshot(&expected))
			fmt.printf(
				"parameters: owner=%d parameter bytes=%d peak=%d allocations=%d\n",
				size_of(o),
				len(o._parameters.storage),
				a.peak,
				a.calls,
			)
		}
		engine_server_handshake_abort(&o)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
}

@(test)
server_parameters_finished_authentication_and_cleanup :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for mode in 0 ..< 8 {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		storage: [2048]u8
		hello := parameters_test_hello(storage[:], []string{"opaque"}, true, []u8{0, 1, 2})
		id := parameters_test_ready(t, &o, &a, hello)
		testing.expect_value(
			t,
			engine_server_handshake_select_parameters(
				&o,
				id,
				{mode = .QUIC, next_protos = []string{"opaque"}, quic_transport_parameters = []u8{9, 8}},
			),
			nil,
		)
		if mode == 4 {
			a.fail_at = 3
		}
		if mode == 5 {
			a.delta = 17
		}
		testing.expect_value(
			t,
			engine_server_handshake_start_flight(&o, store, time.from_nanoseconds(1790000000 * 1000000000)),
			nil,
		)
		transcript: Handshake_Transcript
		transcript_init(&transcript)
		transcript_update(&transcript, hello)
		secret: [32]u8
		for _ in 0 ..< 100 {
			event, _ := engine_server_handshake_peek(&o)
			if event.kind == .None {
				break
			}
			if mode == 4 || mode == 5 {
				testing.expect_value(t, event.kind, .Fatal)
				break
			}
			testing.expect(t, event.kind != .Fatal)
			if event.kind == .Handshake_Bytes {
				transcript_update(&transcript, event.bytes)
			}
			if event.kind == .Traffic_Secret && event.level == .Handshake && event.direction == .Read {
				copy(secret[:], event.secret)
			}
			engine_server_handshake_accept(&o, event.id)
		}
		if mode != 4 && mode != 5 {
			p, e := engine_server_handshake_parameters(&o)
			testing.expect_value(t, e, nil)
			testing.expect(t, !p.authenticated)
			if mode == 2 {
				engine_server_handshake_abort(&o)
			} else if mode == 3 {
				engine_server_handshake_destroy(&o)
			} else {
				finished: [36]u8
				_, fe := finished_encode(finished[:], secret, transcript_snapshot(&transcript))
				assert(fe == nil)
				if mode == 1 {
					finished[35] ~= 1
				}
				_, _, he := engine_server_handshake_feed(&o, .Handshake, finished[:])
				testing.expect_value(t, he, Error(.Finished_Failed) if mode == 1 else nil)
				if mode != 1 {
					p, e = engine_server_handshake_parameters(&o)
					testing.expect_value(t, e, nil)
					testing.expect(t, p.authenticated)
					testing.expect_value(t, string(p.alpn), "opaque")
					testing.expect_value(t, a.live, 11)
					testing.expect(t, mem.check_zero_ptr(&o._transcript, size_of(o._transcript)))
					event, _ := engine_server_handshake_peek(&o)
					testing.expect_value(t, event.kind, .Complete)
					if mode == 6 {
						engine_server_handshake_abort(&o)
					} else if mode == 7 {
						engine_server_handshake_destroy(&o)
					} else {
						engine_server_handshake_accept(&o, event.id)
					}
				}
			}
		}
		_, e := engine_server_handshake_parameters(&o)
		testing.expect_value(t, e, .Invalid_State)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
		ss, _ := certificate_stats(store)
		testing.expect_value(t, ss.active_leases, 0)
	}
}

@(test)
server_parameters_allocation_faults_and_pending_event_cancel :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for stop in 0 ..< 19 {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		storage: [2048]u8
		id := parameters_test_ready(t, &o, &a, parameters_test_hello(storage[:], []string{"h3"}, true, []u8{1}))
		testing.expect_value(
			t,
			engine_server_handshake_select_parameters(
				&o,
				id,
				{mode = .QUIC, next_protos = []string{"h3"}, quic_transport_parameters = []u8{2}},
			),
			nil,
		)
		engine_server_handshake_start_flight(&o, store, time.from_nanoseconds(1790000000 * 1000000000))
		for _ in 0 ..< stop {
			event, _ := engine_server_handshake_peek(&o)
			if event.kind == .None {
				break
			}
			assert(event.kind != .Fatal)
			engine_server_handshake_accept(&o, event.id)
		}
		event, _ := engine_server_handshake_peek(&o)
		if stop % 2 == 0 {
			engine_server_handshake_abort(&o)
		} else {
			engine_server_handshake_destroy(&o)
		}
		testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .Invalid_Event)
		_, e := engine_server_handshake_parameters(&o)
		testing.expect_value(t, e, .Invalid_State)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
		ss, _ := certificate_stats(store)
		testing.expect_value(t, ss.active_leases, 0)
	}
	for mode in 0 ..< 5 {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		storage: [2048]u8
		id := parameters_test_ready(t, &o, &a, parameters_test_hello(storage[:], []string{"h3"}))
		if mode == 0 {
			a.fail_at = 2
		}
		if mode == 1 {
			a.delta = -1
		}
		if mode == 2 {
			a.delta = 17
		}
		if mode == 3 {
			a.error_with_grant = true
		}
		if mode == 4 {
			o._next_id = max(u64)
		}
		e := engine_server_handshake_select_parameters(&o, id, {next_protos = []string{"h3"}})
		// Selecting parameters accepts an existing event, without allocating a
		// new identity. Exhaustion is detected at the next producer event.
		testing.expect_value(t, e, nil if mode == 4 else Error(.Allocation_Refused))
		if mode == 4 {
			engine_server_handshake_start_flight(&o, store, time.from_nanoseconds(1790000000 * 1000000000))
			event, _ := engine_server_handshake_peek(&o)
			testing.expect_value(t, event.kind, .None)
			testing.expect_value(t, o._error, .Event_Identity_Exhausted)
		}
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
}

@(test)
server_parameters_maximum_simultaneous_grants :: proc(t: ^testing.T) {
	a := Owner_Test_Audit {
		backing = context.allocator,
	}
	o: Server_Handshake
	storage: [65536]u8
	name: [255]u8
	peer, local: [1024]u8
	for &b in name[:] {b = 0xff}
	wire := parameters_test_hello(storage[:], []string{string(name[:])}, true, peer[:])
	// Extend the structurally valid hello with one unknown padding extension.
	at := len(wire)
	hello_put_u16(storage[:], &at, 0xbeef)
	hello_put_u16(storage[:], &at, u16(len(storage) - at - 2))
	server_flight_put24(storage[1:4], len(storage) - 4)
	x := 47
	hello_put_u16(storage[:], &x, u16(len(storage) - 49))
	id := parameters_test_ready(t, &o, &a, storage[:])
	testing.expect_value(
		t,
		engine_server_handshake_select_parameters(
			&o,
			id,
			{mode = .QUIC, next_protos = []string{string(name[:])}, quic_transport_parameters = local[:]},
		),
		nil,
	)
	testing.expect_value(t, server_parameters_extensions(&o), nil)
	testing.expect_value(t, a.peak, 69887)
	testing.expect_value(t, a.calls, 3)
	fmt.printf("parameters maximum CH+owned selections+scratch: %d bytes, %d allocations\n", a.peak, a.calls)
	engine_server_handshake_destroy(&o)
	owner_test_clean(t, &a)
}

retry_test_hello :: proc(
	dst: []u8,
	group: Named_Group,
	share: bool,
	extra: []Hello_Test_Extension = nil,
	session: []u8 = nil,
) -> []u8 {
	private: ecdh.Private_Key
	defer ecdh.private_key_clear(&private)
	key: [32]u8
	key[31] = 7
	curve := ecdh.Curve.X25519 if group == .X25519 else .SECP256R1
	assert(ecdh.private_key_set_bytes(&private, curve, key[:]))
	shares: [71]u8
	size := 32 if group == .X25519 else 65
	at := 0
	if share {
		hello_put_u16(shares[:], &at, u16(4 + size))
		hello_put_u16(shares[:], &at, u16(group))
		hello_put_u16(shares[:], &at, u16(size))
		ecdh.private_key_public_bytes(&private, shares[at:at + size])
		at += size
	} else {
		at = 2
	}
	extensions: [16]Hello_Test_Extension
	base := hello_test_extensions(shares[:at])
	copy(extensions[:], base[:])
	groups := [4]u8{0, 2, u8(u16(group) >> 8), u8(group)}
	extensions[1] = {10, groups[:]}
	signatures := [4]u8{0, 2, 4, 1}
	extensions[5] = {50, signatures[:]}
	copy(extensions[6:], extra)
	return hello_test_wire(dst, extensions[:6 + len(extra)], session)
}

retry_test_begin :: proc(
	t: ^testing.T,
	o: ^Server_Handshake,
	a: ^Owner_Test_Audit,
	wire: []u8,
) -> Server_Handshake_Event {
	testing.expect_value(t, engine_server_handshake_init(o, SERVER_HANDSHAKE_DEFAULT_CONFIG, owner_test_allocator(a)), nil)
	n, status, e := engine_server_handshake_feed(o, .Initial, wire)
	testing.expect_value(t, n, len(wire))
	testing.expect_value(t, status, .Need_Event_Drain)
	testing.expect_value(t, e, nil)
	event, _ := engine_server_handshake_peek(o)
	testing.expect_value(t, event.kind, .Handshake_Bytes)
	testing.expect_value(t, event.level, .Initial)
	return event
}

retry_test_mutate_extension :: proc(hello: Server_Client_Hello_View, kind: u16) -> []u8 {
	at := server_retry_extensions_at(hello)
	for at < len(hello.wire) {
		n := int(hello_u16(hello.wire, at + 2))
		if hello_u16(hello.wire, at) == kind {
			return hello.wire[at + 4:at + 4 + n]
		}
		at += 4 + n
	}
	return nil
}

@(test)
server_retry_owner_size_every_split_and_transcript :: proc(t: ^testing.T) {
	// Retry storage replaces application secrets, never enlarges them.
	testing.expect_value(t, size_of(type_of(Server_Flight{}.transient)), size_of(Server_Application_Secrets))
	fmt.printf(
		"retry fixed owner=%d event=%d flight transient=%d\n",
		size_of(Server_Handshake),
		size_of(Server_Handshake_Event),
		size_of(Server_Application_Secrets),
	)
	for group in ([]Named_Group{.X25519, .Secp256r1}) {
		first, second: [1024]u8
		ch1 := retry_test_hello(first[:], group, false, nil, []u8{1, 2, 3})
		ch2 := retry_test_hello(second[:], group, true, nil, []u8{1, 2, 3})
		for split in 0 ..= len(ch2) {
			a := Owner_Test_Audit {
				backing = context.allocator,
			}
			o: Server_Handshake
			event := retry_test_begin(t, &o, &a, ch1)
			reference: Handshake_Transcript
			transcript_init(&reference)
			transcript_update(&reference, ch1)
			transcript_retry(&reference)
			testing.expect_value(t, transcript_snapshot(&o._transcript), transcript_snapshot(&reference))
			testing.expect_value(t, int(event.bytes[38]), 3)
			testing.expect_value(t, hello_u16(event.bytes, len(event.bytes) - 2), u16(group))
			testing.expect_value(t, len(event.bytes), 59)
			for _ in 0 ..< 3 {
				again, _ := engine_server_handshake_peek(&o)
				testing.expect_value(t, again.id, event.id)
				n, st, e := engine_server_handshake_feed(&o, .Initial, ch2)
				testing.expect_value(t, n, 0)
				testing.expect_value(t, st, .Need_Event_Drain)
				testing.expect_value(t, e, nil)
				testing.expect_value(t, engine_server_handshake_start_flight(&o, nil, time.Time{}), .Invalid_State)
			}
			transcript_update(&reference, event.bytes)
			testing.expect_value(t, engine_server_handshake_accept(&o, event.id), nil)
			testing.expect_value(t, transcript_snapshot(&o._transcript), transcript_snapshot(&reference))
			prefix := make([]u8, split)
			copy(prefix, ch2[:split])
			n, _, e := engine_server_handshake_feed(&o, .Initial, prefix)
			testing.expect_value(t, n, split)
			testing.expect_value(t, e, nil)
			for &b in prefix {b = 0xee}; delete(prefix)
			if split < len(ch2) {
				suffix := make([]u8, len(ch2) - split + 2)
				copy(suffix, ch2[split:])
				consumed, st, feed_error := engine_server_handshake_feed(&o, .Initial, suffix)
				testing.expect_value(t, consumed, len(ch2) - split)
				testing.expect_value(t, st, .Need_Event_Drain)
				testing.expect_value(t, feed_error, nil)
				for &b in suffix {b = 0xdd}; delete(suffix)
			}
			transcript_update(&reference, ch2)
			testing.expect_value(t, transcript_snapshot(&o._transcript), transcript_snapshot(&reference))
			peer, _ := engine_server_handshake_peek(&o)
			testing.expect_value(t, peer.kind, .Peer_Parameters)
			testing.expect_value(t, o._selection.group, group)
			testing.expect(t, !server_retry_active(&o))
			testing.expect_value(t, a.live, len(ch2) + 2048)
			engine_server_handshake_destroy(&o)
			owner_test_clean(t, &a)
		}
	}
}

@(test)
server_retry_rejects_changed_or_second_retry_hellos :: proc(t: ^testing.T) {
	for mode in 0 ..< 15 {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		first, second: [2048]u8
		original := []Hello_Test_Extension{{0xbaba, []u8{1, 2, 3}}}
		ch1 := retry_test_hello(first[:], .Secp256r1, false, original, []u8{1, 2})
		event := retry_test_begin(t, &o, &a, ch1)
		engine_server_handshake_accept(&o, event.id)
		extra := original
		if mode == 5 {
			extra = []Hello_Test_Extension{{0xbaba, []u8{1, 2, 3}}, {16, []u8{0, 2, 1, 'x'}}}
		}
		if mode == 8 {
			extra = []Hello_Test_Extension{{0xbaba, []u8{1, 2, 3}}, {44, []u8{0, 1, 1}}}
		}
		if mode == 9 {
			extra = []Hello_Test_Extension{{0xbaba, []u8{1, 2, 4}}}
		}
		if mode == 10 {
			extra = nil
		}
		if mode == 11 {
			extra = []Hello_Test_Extension{{0xbaba, []u8{1, 2, 3}}, {21, []u8{1}}}
		}
		if mode == 12 {
			extra = []Hello_Test_Extension{{0xbaba, []u8{1, 2, 3}}, {0xcccc, nil}}
		}
		group := Named_Group.Secp256r1
		if mode == 7 {
			group = .X25519
		}
		ch2 := retry_test_hello(second[:], group, mode != 6, extra, []u8{1, 2})
		hello, decoded := server_client_hello_decode(ch2)
		if decoded == .None {
			switch mode {
			case 0:
				ch2[6] ~= 1
			case 1:
				ch2[40] ~= 1 // Session ID.
			case 2:
				ch2[45] ~= 1 // Actually change the selected cipher byte.
			case 3:
				d := retry_test_mutate_extension(hello, 43)
				d[len(d) - 1] = 3
			case 4:
				d := retry_test_mutate_extension(hello, 13)
				d[len(d) - 1] = 7
			case 13:
				d := retry_test_mutate_extension(hello, 50)
				d[len(d) - 1] = 2
			case 14:
				d := retry_test_mutate_extension(hello, 51)
				d[3] = 0x18
			}
		}
		n, st, e := engine_server_handshake_feed(&o, .Initial, ch2)
		testing.expect_value(t, n, len(ch2))
		testing.expect_value(t, st, .Terminal)
		testing.expect_value(t, e, .Malformed_Message)
		fatal, _ := engine_server_handshake_peek(&o)
		testing.expect_value(t, fatal.kind, .Fatal)
		testing.expect(t, !server_retry_active(&o))
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
}

@(test)
server_retry_partial_cancel_allocation_failure_and_limits :: proc(t: ^testing.T) {
	first, second: [1024]u8
	ch1 := retry_test_hello(first[:], .Secp256r1, false)
	ch2 := retry_test_hello(second[:], .Secp256r1, true)
	for stop in 0 ..= len(ch2) {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		event := retry_test_begin(t, &o, &a, ch1)
		if stop > 0 {
			engine_server_handshake_accept(&o, event.id)
			n, _, e := engine_server_handshake_feed(&o, .Initial, ch2[:stop])
			testing.expect_value(t, n, stop)
			testing.expect_value(t, e, nil)
		}
		engine_server_handshake_abort(&o)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
	for point in 1 ..= 3 {
		for fault in 0 ..< 4 {
			a := Owner_Test_Audit {
				backing = context.allocator,
			}
			o: Server_Handshake
			engine_server_handshake_init(&o, SERVER_HANDSHAKE_DEFAULT_CONFIG, owner_test_allocator(&a))
			if point == 1 {
				if fault == 0 {
					a.fail_at = 1
				} else if fault == 1 {
					a.delta = -1
				} else if fault == 2 {
					a.delta = 17
				} else {
					a.error_with_grant = true
				}
			}
			if point == 2 { 	// Inject only after ordinary ClientHello allocation.
				n, _, e := engine_server_handshake_feed(&o, .Initial, ch1[:len(ch1) - 1])
				assert(n == len(ch1) - 1 && e == nil)
				if fault == 0 {
					a.fail_at = 2
				} else if fault == 1 {
					a.delta = -1
				} else if fault == 2 {
					a.delta = 17
				} else {
					a.error_with_grant = true
				}
				engine_server_handshake_feed(&o, .Initial, ch1[len(ch1) - 1:])
			} else {
				engine_server_handshake_feed(&o, .Initial, ch1)
				if point == 3 {
					event, _ := engine_server_handshake_peek(&o)
					engine_server_handshake_accept(&o, event.id)
					if fault == 0 {
						a.fail_at = 3
					} else if fault == 1 {
						a.delta = -1
					} else if fault == 2 {
						a.delta = 17
					} else {
						a.error_with_grant = true
					}
					engine_server_handshake_feed(&o, .Initial, ch2)
				}
			}
			fatal, _ := engine_server_handshake_peek(&o)
			testing.expect_value(t, fatal.kind, .Fatal)
			testing.expect_value(t, fatal.error, .Allocation_Refused)
			engine_server_handshake_destroy(&o)
			owner_test_clean(t, &a)
		}
	}
	for mode in 0 ..< 3 {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		event := retry_test_begin(t, &o, &a, ch1)
		engine_server_handshake_accept(&o, event.id)
		if mode == 0 {
			_, _, e := engine_server_handshake_feed(&o, .Handshake, ch2)
			testing.expect_value(t, e, .Wrong_Level)
		}
		if mode == 1 {
			_, _, e := engine_server_handshake_feed(&o, .Initial, []u8{1, 1, 0, 0})
			testing.expect_value(t, e, .Limit_Exceeded)
		}
		if mode == 2 {
			o._next_id = max(u64)
			_, _, e := engine_server_handshake_feed(&o, .Initial, ch2)
			testing.expect_value(t, e, .Event_Identity_Exhausted)
		}
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
}

retry_test_pad :: proc(storage: []u8, wire: []u8) {
	at := len(wire)
	hello_put_u16(storage, &at, 21)
	hello_put_u16(storage, &at, u16(len(storage) - at - 2))
	server_flight_put24(storage[1:4], len(storage) - 4)
	x := 47
	hello_put_u16(storage, &x, u16(len(storage) - 49))
}

@(test)
server_retry_maximum_grants_and_invalid_p256_point :: proc(t: ^testing.T) {
	a := Owner_Test_Audit {
		backing = context.allocator,
	}
	o: Server_Handshake
	first, second: [65536]u8
	ch1 := retry_test_hello(first[:], .Secp256r1, false)
	retry_test_pad(first[:], ch1)
	ch2 := retry_test_hello(second[:], .Secp256r1, true)
	retry_test_pad(second[:], ch2)
	event := retry_test_begin(t, &o, &a, first[:])
	engine_server_handshake_accept(&o, event.id)
	n, _, e := engine_server_handshake_feed(&o, .Initial, second[:])
	testing.expect_value(t, n, 65536)
	testing.expect_value(t, e, nil)
	testing.expect_value(t, a.peak, 133120)
	testing.expect_value(t, a.calls, 3)
	fmt.printf("retry max first+second hello+scratch=%d bytes/%d grants; live after CH2=%d\n", a.peak, a.calls, a.live)
	engine_server_handshake_destroy(&o)
	owner_test_clean(t, &a)
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for mode in 0 ..< 3 {
		b := Owner_Test_Audit {
			backing = context.allocator,
		}
		p: Server_Handshake
		storage: [1024]u8
		wire := retry_test_hello(storage[:], .Secp256r1, true)
		hello, _ := server_client_hello_decode(wire)
		point := retry_test_mutate_extension(hello, 51)[6:]
		if mode == 0 {
			for &b in point[1:] {b = 0}
		}
		if mode == 1 {
			for &b in point[1:] {b = 0xff}
		}
		if mode == 2 {
			point[0] = 2
		}
		engine_server_handshake_init(&p, SERVER_HANDSHAKE_DEFAULT_CONFIG, owner_test_allocator(&b))
		_, _, feed_error := engine_server_handshake_feed(&p, .Initial, wire)
		if mode < 2 {
			testing.expect_value(t, feed_error, nil)
			peer, _ := engine_server_handshake_peek(&p)
			engine_server_handshake_accept(&p, peer.id)
			testing.expect_value(
				t,
				engine_server_handshake_start_flight(&p, store, time.from_nanoseconds(1790000000 * 1000000000)),
				nil,
			)
			fatal, _ := engine_server_handshake_peek(&p)
			testing.expect_value(t, fatal.kind, .Fatal)
			testing.expect_value(t, fatal.error, .Malformed_Message)
		} else {
			testing.expect_value(t, feed_error, .Malformed_Message)
		}
		engine_server_handshake_destroy(&p)
		owner_test_clean(t, &b)
		ss, _ := certificate_stats(store)
		testing.expect_value(t, ss.active_leases, 0)
	}
}

retry_test_psk :: proc(dst: []u8, names: []u8, sizes: []int, changed := false) -> []u8 {
	at := 2
	for name in names {
		hello_put_u16(dst, &at, 1)
		dst[at] = name
		at += 1
		for _ in 0 ..< 4 {dst[at] = 17 if changed else 0; at += 1}
	}
	x := 0
	hello_put_u16(dst, &x, u16(at - 2))
	start := at
	at += 2
	for size in sizes {dst[at] = u8(size); at += 1; for _ in 0 ..< size {dst[at] = 0xaa if changed else 0xbb; at += 1}}
	x = start
	hello_put_u16(dst, &x, u16(at - start - 2))
	return dst[:at]
}

@(test)
server_retry_psk_age_binder_removal_and_padding_rules :: proc(t: ^testing.T) {
	for mode in 0 ..< 12 {
		first, second: [2048]u8
		psk1, psk2: [256]u8
		first_names := []u8{'a', 'b'}
		first_sizes := []int{48, 32}
		second_names := []u8{'a', 'b'}
		second_sizes := []int{48, 32}
		if mode == 1 {
			second_names = []u8{'b'}
			second_sizes = []int{32}
		}
		if mode == 3 {
			second_names = []u8{'a'}
			second_sizes = []int{48}
		}
		if mode == 4 {
			second_names = []u8{'a', 'c'}
		}
		if mode == 5 {
			second_names = []u8{'b', 'a'}
			second_sizes = []int{32, 48}
		}
		if mode == 6 {
			second_sizes = []int{48, 48}
		}
		if mode == 10 {
			first_names = []u8{'a'}
			first_sizes = []int{48}
		}
		if mode == 11 {
			first_names = []u8{'b'}
			first_sizes = []int{32}
		}
		body1 := retry_test_psk(psk1[:], first_names, first_sizes)
		body2 := retry_test_psk(psk2[:], second_names, second_sizes, true)
		ext1 := []Hello_Test_Extension{{45, []u8{1, 1}}, {42, nil}, {41, body1}}
		ext2 := []Hello_Test_Extension{{45, []u8{1, 1}}, {21, []u8{0, 0, 0}}, {41, body2}}
		if mode == 2 || mode == 10 || mode == 11 {
			ext2 = []Hello_Test_Extension{{45, []u8{1, 1}}, {21, nil}}
		}
		if mode == 7 {
			ext2 = []Hello_Test_Extension{{45, []u8{1, 1}}, {42, nil}, {41, body2}}
		}
		if mode == 8 {
			ext2 = []Hello_Test_Extension{{45, []u8{1, 1}}, {21, []u8{1}}, {41, body2}}
		}
		if mode == 9 {
			ext1 = []Hello_Test_Extension{{45, []u8{1, 1}}}
		}
		ch1 := retry_test_hello(first[:], .Secp256r1, false, ext1)
		ch2 := retry_test_hello(second[:], .Secp256r1, true, ext2)
		h1, e1 := server_client_hello_decode(ch1)
		h2, e2 := server_client_hello_decode(ch2)
		testing.expect_value(t, e1, .None)
		if mode == 8 {
			testing.expect_value(t, e2, .Malformed)
			continue
		}
		testing.expect_value(t, e2, .None)
		testing.expect_value(t, server_retry_invariants(h1, h2, .Secp256r1), mode == 0 || mode == 1 || mode == 10)
	}
}

@(test)
server_retry_failure_preserves_last_available_event_identity :: proc(t: ^testing.T) {
	for retry in ([]bool{true, false}) {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		storage: [1024]u8
		wire := retry_test_hello(storage[:], .Secp256r1, !retry)
		engine_server_handshake_init(&o, SERVER_HANDSHAKE_DEFAULT_CONFIG, owner_test_allocator(&a))
		if retry {
			engine_server_handshake_feed(&o, .Initial, wire[:len(wire) - 1])
			o._next_id = max(u64) - 1
			a.fail_at = 2
			_, _, e := engine_server_handshake_feed(&o, .Initial, wire[len(wire) - 1:])
			testing.expect_value(t, e, .Allocation_Refused)
		} else {
			store := flight_test_store(t)
			engine_server_handshake_feed(&o, .Initial, wire)
			peer, _ := engine_server_handshake_peek(&o)
			engine_server_handshake_accept(&o, peer.id)
			engine_server_handshake_start_flight(&o, store, time.from_nanoseconds(1790000000 * 1000000000))
			o._next_id = max(u64) - 1
			a.fail_at = 2
			engine_server_handshake_peek(&o)
			certificate_destroy(store)
		}
		fatal, _ := engine_server_handshake_peek(&o)
		testing.expect_value(t, fatal.kind, .Fatal)
		testing.expect_value(t, fatal.id, max(u64))
		again, _ := engine_server_handshake_peek(&o)
		testing.expect_value(t, again.id, fatal.id)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
}

flight_test_store :: proc(t: ^testing.T, large := false, repeat := 1) -> ^Certificate {
	cert := #load("../../tests/testdata/credentials/rsa2048-valid.pem")
	key := #load("../../tests/testdata/credentials/rsa2048.pem")
	if large {
		cert = #load("../../tests/testdata/credentials/rsa4096-valid.pem")
		key = #load("../../tests/testdata/credentials/rsa4096.pem")
	}
	chain := make([]u8, len(cert) * repeat)
	defer delete(chain)
	for i in 0 ..< repeat {copy(chain[i * len(cert):], cert)}
	c, e := credential_create(chain, key, {}, context.allocator)
	assert(e == nil)
	store, se := certificate_create({}, context.allocator)
	assert(se == nil)
	assert(certificate_publish(store, &c) == nil)
	return store
}

// psk_modes adds psk_key_exchange_modes with psk_dhe_ke, as a client that
// wants a ticket sends it.
flight_test_hello :: proc(dst: []u8, session: []u8 = nil, certificate_offer := true, psk_modes := false) -> ([]u8, [32]u8) {
	private: [32]u8
	for &b, i in private[:] {b = u8(i + 1)}
	public: [32]u8
	x25519.scalarmult_basepoint(public[:], private[:])
	share := hello_test_share()
	copy(share[6:], public[:])
	base := hello_test_extensions(share[:])
	signatures := [4]u8{0, 2, 4, 1}
	modes := [2]u8{1, PSK_DHE_KE}
	extensions: [7]Hello_Test_Extension
	copy(extensions[:], base[:])
	count := 5
	if certificate_offer {
		extensions[count] = {50, signatures[:]}
		count += 1
	}
	if psk_modes {
		extensions[count] = {45, modes[:]}
		count += 1
	}
	return hello_test_wire(dst, extensions[:count], session), private
}

flight_test_start :: proc(
	t: ^testing.T,
	o: ^Server_Handshake,
	a: ^Owner_Test_Audit,
	store: ^Certificate,
	wire: []u8,
) {
	owner_test_ready(t, o, a, wire)
	testing.expect_value(
		t,
		engine_server_handshake_start_flight(o, store, time.from_nanoseconds(1790000000 * 1000000000)),
		nil,
	)
}

@(test)
server_flight_crypto_order_streaming_and_pin :: proc(t: ^testing.T) {
	for large in ([]bool{false, true}) {
		// Repeated DER intentionally exercises a chain cursor; ancestry/trust
		// verification belongs to credential publication policy, not this owner.
		store := flight_test_store(t, large, 3)
		defer certificate_destroy(store)
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		storage: [1024]u8
		session := []u8{1, 2, 3, 4}
		hello, client_private := flight_test_hello(storage[:], session)
		flight_test_start(t, &o, &a, store, hello)
		reference: Handshake_Transcript
		transcript_init(&reference)
		transcript_update(&reference, hello)
		private, random: [32]u8
		for &b, i in private[:] {b = u8(100 + i)}
		for &b, i in random[:] {b = u8(200 + i)}
		testing.expect_value(t, server_flight_prepare_hello(&o, private, random), nil)
		var_private := client_private
		shared: [32]u8
		expected_hs: Handshake_Secrets
		expected_app: Application_Secrets
		flight: [dynamic]u8
		defer delete(flight)
		secret_index := 0
		started := time.tick_now()
		for events := 0; events < 100; events += 1 {
			event, e := engine_server_handshake_peek(&o)
			testing.expect_value(t, e, nil)
			if event.kind == .None {
				break
			}
			before := transcript_snapshot(&o._transcript)
			for _ in 0 ..< 3 {
				again, _ := engine_server_handshake_peek(&o)
				testing.expect_value(t, again.id, event.id)
				testing.expect_value(t, transcript_snapshot(&o._transcript), before)
				testing.expect_value(t, engine_server_handshake_accept(&o, event.id + 1), .Invalid_Event)
			}
			testing.expect(t, event.kind != .Complete && event.kind != .Fatal)
			if event.kind == .Handshake_Bytes {
				testing.expect(t, len(event.bytes) <= 2048)
				if event.level == .Initial {
					sh := event.bytes
					testing.expect_value(t, int(sh[38]), len(session))
					testing.expect_value(t, string(sh[39:43]), string(session))
					testing.expect_value(t, string(sh[6:38]), string(random[:]))
					x25519.scalarmult(shared[:], var_private[:], sh[len(sh) - 32:])
					hs, he := handshake_secrets_derive(shared, hello, sh)
					assert(he == nil)
					expected_hs = hs
					transcript_update(&reference, sh)
					testing.expect_value(
						t,
						string(o._flight.client_handshake_secret[:32]),
						string(expected_hs.client_traffic_secret[:]),
					)
					testing.expect_value(
						t,
						string(o._flight.server_handshake_secret[:32]),
						string(expected_hs.server_traffic_secret[:]),
					)
					testing.expect_value(t, o._flight.cipher, Cipher_Suite.TLS_AES_128_GCM_SHA256)
				} else {
					append(&flight, ..event.bytes)
					transcript_update(&reference, event.bytes)
				}
			} else if event.kind == .Traffic_Secret {
				expected: [32]u8
				switch secret_index {
				case 0:
					expected = expected_hs.server_traffic_secret
				case 1:
					expected = expected_hs.client_traffic_secret
				case 2:
					expected_app = application_secrets_derive(
						expected_hs.handshake_secret,
						transcript_snapshot(&reference),
					)
					expected = expected_app.server_traffic_secret
				case 3:
					expected = expected_app.client_traffic_secret
				case:
					testing.expect(t, false)
				}
				testing.expect_value(t, event.direction, .Write if secret_index % 2 == 0 else .Read)
				testing.expect_value(t, event.level, .Handshake if secret_index < 2 else .Application)
				testing.expect_value(t, string(event.secret), string(expected[:]))
				secret_index += 1
			}
			testing.expect_value(t, engine_server_handshake_accept(&o, event.id), nil)
			testing.expect_value(t, transcript_snapshot(&o._transcript), transcript_snapshot(&reference))
			// Closing the store retires the generation, but every pending DER
			// chunk/signature still succeeds under the same live lease. The
			// lease is returned once the flight is done and Finished is awaited.
			if events == 0 {
				testing.expect_value(t, certificate_close(store), nil)
			}
			stats, _ := certificate_stats(store)
			testing.expect_value(t, stats.active_leases, 0 if o._phase == .Await_Client_Finished else 1)
		}
		testing.expect_value(t, secret_index, 4)
		testing.expect_value(t, o._phase, .Await_Client_Finished)
		testing.expect(t, mem.check_zero_ptr(&o._flight.keys, size_of(o._flight.keys)))
		testing.expect(
			t,
			mem.check_zero_ptr(&o._flight.server_handshake_secret, size_of(o._flight.server_handshake_secret)),
		)
		testing.expect(t, mem.check_zero_ptr(&o._flight.application, size_of(o._flight.application)))
		// The store was closed, so releasing the last lease destroys the
		// retired generation.
		ss, _ := certificate_stats(store)
		testing.expect_value(t, ss.active_leases, 0)
		testing.expect_value(t, ss.generations, 0)
		// Decode concatenated test output independently of producer stages.
		at := 0
		expected_types := []u8{8, 11, 15, 20}
		verify_transcript: Handshake_Transcript
		transcript_init(&verify_transcript)
		transcript_update(&verify_transcript, hello)
		public: [32]u8
		x25519.scalarmult_basepoint(public[:], private[:])
		sh: [122]u8
		shn := server_flight_hello(sh[:], session, public, random)
		transcript_update(&verify_transcript, sh[:shn])
		for kind in expected_types {
			n := 4 + handshake_body_size(flight[at:])
			msg := flight[at:at + n]
			testing.expect_value(t, msg[0], kind)
			if kind == 15 {
				leaf: x509.Certificate
				certmsg := flight[6:]
				length := int(certmsg[8]) << 16 | int(certmsg[9]) << 8 | int(certmsg[10])
				parsed, pe := x509.parse(certmsg[11:11 + length], context.allocator)
				assert(pe == .None)
				leaf = parsed
				pub: rsa.Public_Key
				assert(rsa.public_key_set_bytes(&pub, leaf.rsa_n, leaf.rsa_e))
				signed := certificate_verify_input(transcript_snapshot(&verify_transcript), true)
				testing.expect(t, rsa.verify_pss(&pub, .SHA256, 32, signed[:], msg[8:], mgf1_algo = .SHA256))
				rsa.public_key_clear(&pub)
				x509.destroy(&leaf)
			}
			if kind == 20 {
				testing.expect_value(
					t,
					engine_finished_verify(msg, expected_hs.server_traffic_secret, transcript_snapshot(&verify_transcript)),
					nil,
				)
			}
			transcript_update(&verify_transcript, msg)
			at += n
		}
		testing.expect_value(t, at, len(flight))
		fmt.printf(
			"flight RSA%d: output=%d owner=%d peak=%d allocations=%d signing+drain=%v\n",
			4096 if large else 2048,
			len(flight),
			size_of(o),
			a.peak,
			a.calls,
			time.tick_since(started),
		)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
		ss, _ = certificate_stats(store)
		testing.expect_value(t, ss.active_leases, 0)
		testing.expect_value(t, ss.generations, 0)
	}
}

@(test)
server_flight_admission_rejections :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	// Mode 0 was a ClientHello whose signature_algorithms leave out the
	// chain's algorithm, which is no rejection: the chain is sent.
	for mode in 1 ..< 5 {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		storage: [1024]u8
		wire, _ := flight_test_hello(storage[:], nil, mode != 0)
		owner_test_ready(t, &o, &a, wire)
		now := time.from_nanoseconds(1790000000 * 1000000000)
		if mode == 1 {
			now = time.from_nanoseconds(0)
		}
		if mode == 2 {
			now = time.from_nanoseconds(max(i64))
		}
		if mode == 3 {
			o._hello.has_quic_transport_parameters = true
		}
		s := store
		if mode == 4 {
			s = nil
		}
		e := engine_server_handshake_start_flight(&o, s, now)
		// The certificate refused with its own cause, or its leaf is not valid
		// at now (x509's: Not_Yet_Valid, Expired).
		_, refused := e.(Certificate_Error)
		_, invalid := e.(x509.Error)
		testing.expectf(t, e == .Unsupported_Offer || refused || invalid, "mode %d: %v", mode, e)
		event, _ := engine_server_handshake_peek(&o)
		testing.expect_value(t, event.kind, .Fatal)
		stats, _ := certificate_stats(store)
		testing.expect_value(t, stats.active_leases, 0)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
}

@(test)
server_flight_abort_each_event_and_allocation_failure :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for stop in 0 ..< 16 {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		storage: [1024]u8
		wire, _ := flight_test_hello(storage[:])
		flight_test_start(t, &o, &a, store, wire)
		for _ in 0 ..< stop {
			event, _ := engine_server_handshake_peek(&o)
			if event.kind == .None {
				break
			}
			testing.expect_value(t, engine_server_handshake_accept(&o, event.id), nil)
		}
		event, _ := engine_server_handshake_peek(&o)
		engine_server_handshake_abort(&o)
		testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .Invalid_Event)
		stats, _ := certificate_stats(store)
		testing.expect_value(t, stats.active_leases, 0)
		testing.expect(t, mem.check_zero_ptr(&o._flight, size_of(o._flight)))
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
	for mode in 0 ..< 4 {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		storage: [1024]u8
		wire, _ := flight_test_hello(storage[:])
		flight_test_start(t, &o, &a, store, wire)
		switch mode {
		case 0:
			a.fail_at = 2
		case 1:
			a.delta = 17
		case 2:
			a.error_with_grant = true
		case 3:
			o._next_id = max(u64)
		}
		event, _ := engine_server_handshake_peek(&o)
		testing.expect_value(t, event.kind, .Fatal if mode != 3 else .None)
		stats, _ := certificate_stats(store)
		testing.expect_value(t, stats.active_leases, 0)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
}

@(test)
server_flight_rejects_zero_share_and_signing_failure :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for bad_share in ([]bool{true, false}) {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		storage: [1024]u8
		wire, _ := flight_test_hello(storage[:])
		flight_test_start(t, &o, &a, store, wire)
		if bad_share {
			for &b in o._selection.peer_key_share {b = 0}
		} else {
			for o._flight.stage != .Verify {
				event, _ := engine_server_handshake_peek(&o)
				assert(event.kind != .None && event.kind != .Fatal)
				assert(engine_server_handshake_accept(&o, event.id) == nil)
			}
			// Simulate a lost lease at the signing boundary (internal fault
			// injection only). It must terminate without bytes or success.
			assert(certificate_release(store, &o._flight.lease) == nil)
		}
		event, _ := engine_server_handshake_peek(&o)
		testing.expect_value(t, event.kind, .Fatal)
		testing.expect_value(t, event.error, .Malformed_Message if bad_share else .Invalid_Lease)
		stats, _ := certificate_stats(store)
		testing.expect_value(t, stats.active_leases, 0)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
}

// Recordless client side: collect exact accepted output into a separate hash,
// and use the public Read secret event rather than inspecting engine secrets.
finished_test_start :: proc(
	t: ^testing.T,
	o: ^Server_Handshake,
	a: ^Owner_Test_Audit,
	store: ^Certificate,
) -> (
	wire: [36]u8,
) {
	storage: [1024]u8
	hello, _ := flight_test_hello(storage[:])
	flight_test_start(t, o, a, store, hello)
	transcript: Handshake_Transcript
	transcript_init(&transcript)
	transcript_update(&transcript, hello)
	secret: [32]u8
	for _ in 0 ..< 100 {
		event, _ := engine_server_handshake_peek(o)
		if event.kind == .None {
			break
		}
		testing.expect(t, event.kind != .Fatal && event.kind != .Complete)
		n, status, e := engine_server_handshake_feed(o, .Handshake, ([]u8){20, 0, 0, 32})
		testing.expect_value(t, n, 0)
		testing.expect_value(t, status, .Need_Event_Drain)
		testing.expect_value(t, e, nil)
		if event.kind == .Handshake_Bytes {
			transcript_update(&transcript, event.bytes)
		}
		if event.kind == .Traffic_Secret && event.level == .Handshake && event.direction == .Read {
			copy(secret[:], event.secret)
		}
		testing.expect_value(t, engine_server_handshake_accept(o, event.id), nil)
	}
	testing.expect_value(t, o._phase, .Await_Client_Finished)
	testing.expect_value(t, transcript_snapshot(&o._transcript), transcript_snapshot(&transcript))
	n, e := finished_encode(wire[:], secret, transcript_snapshot(&transcript))
	testing.expect_value(t, n, 36)
	testing.expect_value(t, e, nil)
	return
}

finished_test_erased :: proc(
	t: ^testing.T,
	o: ^Server_Handshake,
	a: ^Owner_Test_Audit,
	store: ^Certificate,
) {
	owner_test_clean(t, a)
	testing.expect(t, mem.check_zero_ptr(&o._flight, size_of(o._flight)))
	testing.expect(t, mem.check_zero_ptr(&o._transcript, size_of(o._transcript)))
	testing.expect(t, mem.check_zero(o._secret[:]) && mem.check_zero(o._header[:]))
	testing.expect(t, o._input == nil && o._output == nil && o._received == 0 && o._message_size == 0)
	stats, _ := engine_server_handshake_stats(o)
	testing.expect_value(t, stats.live_bytes, 0)
	ss, _ := certificate_stats(store)
	testing.expect_value(t, ss.active_leases, 0)
}

@(test)
server_finished_every_split_and_single_completion :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for split in 0 ..= 37 {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		wire := finished_test_start(t, &o, &a, store)
		calls := a.calls
		a.fail_at = calls + 1 // Finished never acquires another grant.
		if split == 37 {
			for i in 0 ..< 35 {
				n, status, e := engine_server_handshake_feed(&o, .Handshake, wire[i:i + 1])
				testing.expect_value(t, n, 1)
				testing.expect_value(t, status, .Need_Input)
				testing.expect_value(t, e, nil)
			}
			n, status, e := engine_server_handshake_feed(&o, .Handshake, wire[35:])
			testing.expect_value(t, n, 1)
			testing.expect_value(t, status, .Need_Event_Drain)
			testing.expect_value(t, e, nil)
		} else {
			prefix := wire
			n, status, e := engine_server_handshake_feed(&o, .Handshake, prefix[:split])
			testing.expect_value(t, n, split)
			testing.expect_value(t, e, nil)
			for &b in prefix[:] {b = 0xaa} 	// Feed retained no caller borrow.
			if split < 36 {
				testing.expect_value(t, status, .Need_Input)
				n, status, e = engine_server_handshake_feed(&o, .Handshake, wire[split:])
				testing.expect_value(t, n, 36 - split)
				testing.expect_value(t, e, nil)
			}
			testing.expect_value(t, status, .Need_Event_Drain)
		}
		finished_test_erased(t, &o, &a, store)
		testing.expect_value(t, a.calls, calls)
		event, _ := engine_server_handshake_peek(&o)
		testing.expect_value(t, event.kind, .Complete)
		for _ in 0 ..< 3 {
			again, _ := engine_server_handshake_peek(&o)
			testing.expect_value(t, again.id, event.id)
			testing.expect_value(t, engine_server_handshake_accept(&o, event.id + 1), .Invalid_Event)
		}
		// Terminal feed never consumes a duplicate, a later old-level suffix,
		// or application bytes. Only the binding can handle application input.
		for level in Server_Handshake_Level {
			n, status, e := engine_server_handshake_feed(&o, level, wire[:])
			testing.expect_value(t, n, 0)
			testing.expect_value(t, status, .Terminal)
			testing.expect_value(t, e, .Invalid_State)
		}
		testing.expect_value(t, engine_server_handshake_accept(&o, event.id), nil)
		testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .Invalid_Event)
		n, status, e := engine_server_handshake_feed(&o, .Handshake, nil)
		testing.expect_value(t, n, 0)
		testing.expect_value(t, status, .Terminal)
		testing.expect_value(t, e, nil)
		none, _ := engine_server_handshake_peek(&o)
		testing.expect_value(t, none.kind, .None)
		engine_server_handshake_destroy(&o)
		finished_test_erased(t, &o, &a, store)
	}
}

@(test)
server_finished_malformed_mac_transcript_suffix_and_exhaustion :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for mode in 0 ..< 40 {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		wire := finished_test_start(t, &o, &a, store)
		input: [72]u8
		copy(input[:], wire[:])
		length := 36
		want: Error = .Finished_Failed
		count := 36
		if mode < 36 {
			input[mode] ~= 1
			if mode < 4 {
				want = .Malformed_Message
				count = 1 if mode == 0 else 4
			}
		} else if mode == 36 {
			transcript_update(&o._transcript, ([]u8){0}) // Correct MAC for a different transcript.
		} else if mode == 37 {
			copy(input[36:], wire[:])
			length = 72
			want = .Malformed_Message
		} else if mode == 38 {
			input[36] = 0xff
			length = 37
			want = .Malformed_Message
		} else {
			o._next_id = max(u64)
			want = .Event_Identity_Exhausted
		}
		n, status, e := engine_server_handshake_feed(&o, .Handshake, input[:length])
		testing.expect_value(t, n, count)
		testing.expect_value(t, status, .Terminal)
		testing.expect_value(t, e, want)
		event, _ := engine_server_handshake_peek(&o)
		testing.expect_value(t, event.kind, .None if mode == 39 else .Fatal)
		finished_test_erased(t, &o, &a, store)
		n, status, e = engine_server_handshake_feed(&o, .Handshake, wire[:])
		testing.expect_value(t, n, 0)
		testing.expect_value(t, status, .Terminal)
		testing.expect_value(t, e, want)
		if event.kind == .Fatal {
			testing.expect_value(t, engine_server_handshake_accept(&o, event.id), nil)
		}
		engine_server_handshake_abort(&o)
		engine_server_handshake_destroy(&o)
		finished_test_erased(t, &o, &a, store)
	}
}

@(test)
server_finished_wrong_level_partial_cancel_and_pending_complete_teardown :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer certificate_destroy(store)
	for stop in 0 ..= 36 {
		for mode in 0 ..< 4 {
			a := Owner_Test_Audit {
				backing = context.allocator,
			}
			o: Server_Handshake
			wire := finished_test_start(t, &o, &a, store)
			n, _, e := engine_server_handshake_feed(&o, .Handshake, wire[:stop])
			testing.expect_value(t, n, stop)
			testing.expect_value(t, e, nil)
			if stop < 36 && mode < 2 {
				level := Server_Handshake_Level.Initial if mode == 0 else .Application
				consumed, status, feed_error := engine_server_handshake_feed(&o, level, wire[stop:])
				testing.expect_value(t, consumed, 0)
				testing.expect_value(t, status, .Terminal)
				testing.expect_value(t, feed_error, .Wrong_Level)
			} else if mode % 2 == 0 {
				engine_server_handshake_abort(&o)
			} else {
				engine_server_handshake_destroy(&o)
			}
			finished_test_erased(t, &o, &a, store)
			engine_server_handshake_abort(&o)
			engine_server_handshake_destroy(&o)
			finished_test_erased(t, &o, &a, store)
		}
	}
}

@(test)
server_finished_binds_the_credential_generation_without_holding_it :: proc(t: ^testing.T) {
	for mode in 0 ..< 5 {
		store := flight_test_store(t)
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		wire := finished_test_start(t, &o, &a, store)
		ss, _ := certificate_stats(store)
		testing.expect_value(t, ss.active_leases, 0)
		// The signed flight no longer pins the generation: host retirement
		// frees it while the handshake awaits the client's Finished.
		testing.expect_value(t, certificate_close(store), nil)
		ss, _ = certificate_stats(store)
		testing.expect_value(t, ss.generations, 0)
		if mode < 2 {
			if mode == 1 {
				wire[35] ~= 1
			}
			_, _, e := engine_server_handshake_feed(&o, .Handshake, wire[:])
			testing.expect_value(t, e, nil if mode == 0 else Error(.Finished_Failed))
		} else if mode == 2 {
			engine_server_handshake_abort(&o)
		} else if mode == 3 {
			engine_server_handshake_destroy(&o)
		} else {
			_, _, e := engine_server_handshake_feed(&o, .Initial, wire[:])
			testing.expect_value(t, e, .Wrong_Level)
		}
		ss, _ = certificate_stats(store)
		testing.expect_value(t, ss.active_leases, 0)
		testing.expect_value(t, ss.generations, 0)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
		ss, _ = certificate_stats(store)
		testing.expect_value(t, ss.active_leases, 0)
		certificate_destroy(store)
	}
}

@(test)
server_handshake_returns_the_lease_before_client_finished :: proc(t: ^testing.T) {
	// A store admitting one lease: a client that never sends Finished must not
	// keep the next handshake from signing its flight.
	cert := #load("../../tests/testdata/credentials/rsa2048-valid.pem")
	key := #load("../../tests/testdata/credentials/rsa2048.pem")
	c, ce := credential_create(cert, key, {}, context.allocator)
	assert(ce == nil)
	store, se := certificate_create({max_leases = 1}, context.allocator)
	assert(se == nil)
	assert(certificate_publish(store, &c) == nil)
	a1 := Owner_Test_Audit {
		backing = context.allocator,
	}
	o1: Server_Handshake
	_ = finished_test_start(t, &o1, &a1, store)
	testing.expect_value(t, o1._phase, .Await_Client_Finished)
	ss, _ := certificate_stats(store)
	testing.expect_value(t, ss.active_leases, 0)

	storage: [1024]u8
	hello, _ := flight_test_hello(storage[:])
	a2 := Owner_Test_Audit {
		backing = context.allocator,
	}
	o2: Server_Handshake
	owner_test_ready(t, &o2, &a2, hello)
	testing.expect_value(
		t,
		engine_server_handshake_start_flight(&o2, store, time.from_nanoseconds(1790000000 * 1000000000)),
		nil,
	)
	ss, _ = certificate_stats(store)
	testing.expect_value(t, ss.active_leases, 1)

	engine_server_handshake_destroy(&o2)
	owner_test_clean(t, &a2)
	engine_server_handshake_destroy(&o1)
	owner_test_clean(t, &a1)
	ss, _ = certificate_stats(store)
	testing.expect_value(t, ss.active_leases, 0)
	certificate_destroy(store)
}

@(test)
server_tickets_authenticated_rotation_expiry_and_revocation :: proc(t: ^testing.T) {
	keys: Server_Ticket_Keys
	testing.expect_value(t, engine_server_ticket_keys_init(&keys, time.Hour), .None)
	defer server_ticket_keys_close(&keys)
	config := Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
	}
	now := time.now()
	sec := time.to_unix_seconds(now)
	claims := Server_Ticket_Claims {
		issued        = sec,
		expires       = sec + 3600,
		peer_expires  = sec + 600,
		generation    = 9,
		policy_epoch  = 1,
		authenticated = true,
	}
	claims.psk[0] = 7
	claims.peer[0] = 8
	wire: [TICKET_WIRE_SIZE]u8
	testing.expect(t, server_ticket_crypt(&config, &claims, wire[:], true, now))
	opened: Server_Ticket_Claims
	testing.expect(t, server_ticket_crypt(&config, &opened, wire[:], false, now))
	testing.expect_value(t, opened, claims)
	for offset in ([]int {
			0,
			8,
			20,
			TICKET_WIRE_SIZE - 1,
		}) {
		bad := wire
		bad[offset] ~= 1
		testing.expect(t, !server_ticket_crypt(&config, &opened, bad[:], false, now))
	}
	testing.expect_value(t, engine_server_ticket_keys_rotate(&keys, now), .None)
	testing.expect(t, server_ticket_crypt(&config, &opened, wire[:], false, now))
	testing.expect_value(t, engine_server_ticket_keys_rotate(&keys, now), .None)
	testing.expect(t, !server_ticket_crypt(&config, &opened, wire[:], false, now))
	testing.expect(t, server_ticket_crypt(&config, &claims, wire[:], true, now))
	testing.expect(t, !server_ticket_crypt(&config, &opened, wire[:], false, time.time_add(now, 601 * time.Second)))
	server_ticket_keys_close(&keys)
	testing.expect(
		t,
		crypto.is_zero_constant_time(keys._current.secret[:]) == 1 &&
		crypto.is_zero_constant_time(keys._previous.secret[:]) == 1,
	)
	testing.expect(t, !server_ticket_config_valid(&config))
}

// A ticket carries the client's authentication, which ends when the client's
// chain does (Go's chain-expiry hardening): an authenticated ticket opens only
// before the earliest not_after of that chain, while an unauthenticated one
// ignores the field.
@(test)
server_ticket_refused_once_the_client_chain_expired :: proc(t: ^testing.T) {
	keys: Server_Ticket_Keys
	testing.expect_value(t, engine_server_ticket_keys_init(&keys, time.Hour), .None)
	defer server_ticket_keys_close(&keys)
	config := Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
	}
	now := time.now()
	sec := time.to_unix_seconds(now)
	authenticated := Server_Ticket_Claims {
		issued        = sec,
		expires       = sec + 3600,
		peer_expires  = sec + 1,
		policy_epoch  = 1,
		authenticated = true,
	}
	anonymous := authenticated
	anonymous.authenticated = false
	anonymous.peer_expires = sec - 1
	with_peer, without_peer: [TICKET_WIRE_SIZE]u8
	testing.expect(t, server_ticket_crypt(&config, &authenticated, with_peer[:], true, now))
	testing.expect(t, server_ticket_crypt(&config, &anonymous, without_peer[:], true, now))
	opened: Server_Ticket_Claims
	testing.expect(t, server_ticket_crypt(&config, &opened, with_peer[:], false, now))
	testing.expect(t, server_ticket_crypt(&config, &opened, without_peer[:], false, now))
	later := time.time_add(now, time.Second)
	testing.expect(t, !server_ticket_crypt(&config, &opened, with_peer[:], false, later))
	testing.expect(t, server_ticket_crypt(&config, &opened, without_peer[:], false, later))
}

// Drives a real full handshake through ticket issuance; no synthetic success or
// caller-installed PSK can manufacture the ticket used in the next handshake.
@(private)
ticket_test_issue :: proc(t: ^testing.T, identity: ^Certificate, config: Server_Handshake_Config) -> Session {
	owner: Server_Handshake
	assert(engine_server_handshake_init(&owner, config, context.allocator) == nil)
	defer engine_server_handshake_destroy(&owner)
	wire: [1024]u8
	hello, _ := flight_test_hello(wire[:], psk_modes = true)
	_, _, e := engine_server_handshake_feed(&owner, .Initial, hello)
	assert(e == nil)
	event, _ := engine_server_handshake_peek(&owner)
	assert(engine_server_handshake_accept(&owner, event.id) == nil)
	assert(engine_server_handshake_start_flight(&owner, identity, time.now()) == nil)
	for _ in 0 ..< 100 {
		event, _ = engine_server_handshake_peek(&owner)
		if event.kind == .None {
			break
		}
		assert(event.kind != .Fatal)
		assert(engine_server_handshake_accept(&owner, event.id) == nil)
	}
	master := owner._resumption.master
	defer crypto.zero_explicit(&master, size_of(master))
	finished: [36]u8
	_, fe := finished_encode(finished[:], server_test_client_secret(&owner), transcript_snapshot(&owner._transcript))
	assert(fe == nil)
	transcript := owner._transcript
	transcript_update(&transcript, finished[:])
	hash := transcript_snapshot(&transcript)
	secret: [32]u8
	schedule_expand(.SHA256, master[:], "res master", hash[:], secret[:])
	defer crypto.zero_explicit(&secret, size_of(secret))
	_, _, e = engine_server_handshake_feed(&owner, .Handshake, finished[:])
	assert(e == nil)
	event, _ = engine_server_handshake_peek(&owner)
	testing.expect_value(t, event.kind, .Handshake_Bytes)
	testing.expect_value(t, event.level, .Application)
	session: Session
	assert(session_remember(&session, secret, event.bytes, "localhost", time.now()))
	testing.expect(t, !server_handshake_resumed(&owner))
	assert(engine_server_handshake_accept(&owner, event.id) == nil)
	event, _ = engine_server_handshake_peek(&owner)
	testing.expect_value(t, event.kind, .Complete)
	assert(engine_server_handshake_accept(&owner, event.id) == nil)
	testing.expect_value(t, owner._stats.live_bytes, 0)
	return session
}

@(test)
server_tickets_binder_context_and_fallback :: proc(t: ^testing.T) {
	identity := mtls_store(t, #load("../../tests/testdata/mtls/server.pem"), #load("../../tests/testdata/mtls/server-key.pem"))
	defer certificate_destroy(identity)
	for mode in 0 ..< 10 {
		keys: Server_Ticket_Keys
		assert(engine_server_ticket_keys_init(&keys, time.Hour) == .None)
		defer server_ticket_keys_close(&keys)
		ticket := Server_Ticket_Config {
			keys         = &keys,
			lifetime     = time.Hour,
			policy_epoch = 1,
		}
		config := SERVER_HANDSHAKE_DEFAULT_CONFIG
		config.tickets = &ticket
		session := ticket_test_issue(t, identity, config)
		defer session_clear(&session)
		if mode == 2 {
			session.ticket[0] ~= 1
		}
		if mode == 3 {
			ticket.policy_epoch = 2
		}
		if mode == 4 {
			assert(engine_server_ticket_keys_rotate(&keys, time.now()) == .None)
			assert(engine_server_ticket_keys_rotate(&keys, time.now()) == .None)
		}
		wire: [4096]u8
		hello, _ := flight_test_hello(wire[:])
		n, offered := resumption_client_hello_offer(wire[:], len(hello), &session, time.now())
		assert(offered)
		if mode == 1 {
			wire[n - 1] ~= 1
		}
		owner: Server_Handshake
		assert(engine_server_handshake_init(&owner, config, context.allocator) == nil)
		_, _, e := engine_server_handshake_feed(&owner, .Initial, wire[:n])
		assert(e == nil)
		event, _ := engine_server_handshake_peek(&owner)
		assert(engine_server_handshake_accept(&owner, event.id) == nil)
		if mode == 5 {
			assert(server_parameters_select(&owner, {}) == nil)
			owner._parameters.value.alpn = transmute([]u8)string("h2")
		}
		if mode == 7 {
			owner._hello.server_name = transmute([]u8)string("other.example")
		}
		if mode == 8 {
			replacement, ce := credential_create(
				#load("../../tests/testdata/mtls/server.pem"),
				#load("../../tests/testdata/mtls/server-key.pem"),
				{},
				context.allocator,
			); assert(ce == nil); assert(certificate_publish(identity, &replacement) == nil)
		}
		roots: Cert_Pool
		defer cert_pool_destroy(&roots)
		policy: Client_Auth_Config
		if mode == 9 {
			if added, roots_error := engine_cert_pool_parse(&roots, #load("../../tests/testdata/mtls/root.pem")); !added || roots_error != nil {
				panic("the trust roots did not load")
			}
			policy = {
				client_auth  = .Require_And_Verify_Client_Cert,
				client_cas = roots.roots[:roots.count],
			}
			owner._config.client_auth = &policy
		}
		now := time.now()
		if mode == 6 {
			now = time.time_add(now, 2 * time.Hour)
		}
		e = engine_server_handshake_start_flight(&owner, identity, now)
		if mode == 1 {
			testing.expect_value(t, e, .Binder_Failed)
			testing.expect_value(t, server_async_alert(e), u8(Alert_Description.Decrypt_Error))
		} else {
			testing.expect_value(t, e, nil)
			testing.expect_value(t, owner._resumed, mode == 0)
		}
		// Changed authenticated context must choose a complete new handshake.
		engine_server_handshake_abort(&owner)
		engine_server_handshake_destroy(&owner)
		testing.expect_value(t, owner._stats.live_bytes, 0)
	}
}

// The client handshake traffic secret of a TLS_AES_128_GCM_SHA256 flight.
server_test_client_secret :: proc(owner: ^Server_Handshake) -> (secret: [32]u8) {
	copy(secret[:], owner._flight.client_handshake_secret[:32])
	return
}

@(test)
server_ecdsa_typed_offer_admission_and_finished_lifetime :: proc(t: ^testing.T) {
	for mode in 0 ..< 4 {
		store: ^Certificate
		if mode == 1 {
			store = flight_test_store(t)
		} else {
			c, e := credential_create(
				#load("../../tests/testdata/credentials/p256-valid.pem"),
				#load("../../tests/testdata/credentials/p256.pem"),
				{},
				context.allocator,
			); assert(e == nil)
			var_error: Error
			store, var_error = certificate_create({}, context.allocator)
			assert(var_error == nil)
			assert(certificate_publish(store, &c) == nil)
		}
		defer certificate_destroy(store)
		share := hello_test_share()
		base := hello_test_extensions(share[:])
		base[2].data = []u8{0, 2, 4, 3}
		if mode == 2 {
			base[2].data = []u8{0, 2, 8, 4}
		}
		exts: [6]Hello_Test_Extension
		copy(exts[:], base[:])
		exts[5] = {50, []u8{0, 2, 4, 3}}
		if mode == 3 {
			exts[5].data = []u8{0, 2, 4, 1}
		}
		storage: [1024]u8
		hello := hello_test_wire(storage[:], exts[:])
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		owner_test_ready(t, &o, &a, hello)
		e := engine_server_handshake_start_flight(&o, store, time.from_nanoseconds(1790000000 * 1000000000))
		// Mode 3's signature_algorithms_cert leaves out the chain's own
		// algorithm: the chain is sent all the same.
		if mode != 0 && mode != 3 {
			testing.expect_value(t, e, .Unsupported_Offer)
		} else {
			testing.expect_value(t, e, nil)
			saw_verify := false
			for _ in 0 ..< 100 {
				event, ee := engine_server_handshake_peek(&o)
				testing.expect_value(t, ee, nil)
				if event.kind == .None {
					break
				}
				testing.expect(t, event.kind != .Fatal)
				if event.kind == .Handshake_Bytes && len(event.bytes) > 8 && event.bytes[0] == 15 {
					saw_verify = true
					testing.expect_value(t, hello_u16(event.bytes, 4), u16(0x0403))
					testing.expect(t, len(event.bytes) >= 16 && len(event.bytes) <= 80)
				}
				testing.expect_value(t, engine_server_handshake_accept(&o, event.id), nil)
			}
			testing.expect(t, saw_verify)
			testing.expect_value(t, o._phase, .Await_Client_Finished)
			snap, _ := certificate_stats(store)
			testing.expect_value(t, snap.active_leases, 0)
		}
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
		snap, _ := certificate_stats(store)
		testing.expect_value(t, snap.active_leases, 0)
	}
}

// A chain shaped like Let's Encrypt's ECDSA ones (P-384 issuers signing with
// ecdsa-with-SHA384 over a P-256 leaf) is served whether the client lists
// ecdsa_secp384r1_sha384 in signature_algorithms_cert (mode 1), lists only
// other schemes (mode 2) or sends none (mode 0): the flight runs to the
// client's Finished with both certificates.
@(test)
server_serves_a_chain_signed_with_ecdsa_sha384 :: proc(t: ^testing.T) {
	for mode in 0 ..< 3 {
		credential, ce := credential_create(
			#load("../../tests/testdata/credentials/p384-chain.pem"),
			#load("../../tests/testdata/credentials/p256.pem"),
			{},
			context.allocator,
		)
		testing.expect_value(t, ce, nil)
		assert(credential != nil)
		leaf, _ := credential_certificate_algorithms(credential, 0)
		issuer, _ := credential_certificate_algorithms(credential, 1)
		testing.expect_value(t, leaf.signature, x509.Signature_Algorithm.ECDSA_SHA384)
		testing.expect_value(t, issuer.signature, x509.Signature_Algorithm.ECDSA_SHA384)
		testing.expect_value(t, issuer.subject_key, x509.Public_Key_Algorithm.ECDSA_P384)
		store, se := certificate_create({}, context.allocator)
		assert(se == nil)
		assert(certificate_publish(store, &credential) == nil)
		share := hello_test_share()
		base := hello_test_extensions(share[:])
		base[2].data = []u8{0, 2, 4, 3}
		exts: [6]Hello_Test_Extension
		copy(exts[:], base[:])
		exts[5] = {50, []u8{0, 4, 5, 3, 4, 3}}
		if mode == 2 {
			exts[5].data = []u8{0, 4, 4, 3, 8, 4}
		}
		storage: [1024]u8
		hello := hello_test_wire(storage[:], exts[:5 if mode == 0 else 6])
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		owner_test_ready(t, &o, &a, hello)
		e := engine_server_handshake_start_flight(&o, store, time.from_nanoseconds(1790000000 * 1000000000))
		testing.expect_value(t, e, nil)
		testing.expect_value(t, o._flight.count, 2)
		saw_certificate := false
		for _ in 0 ..< 100 {
			event, ee := engine_server_handshake_peek(&o)
			testing.expect_value(t, ee, nil)
			if event.kind == .None {
				break
			}
			testing.expect(t, event.kind != .Fatal)
			if event.kind == .Handshake_Bytes && len(event.bytes) > 4 && event.bytes[0] == 11 {
				saw_certificate = true
			}
			testing.expect_value(t, engine_server_handshake_accept(&o, event.id), nil)
		}
		testing.expect(t, saw_certificate)
		testing.expect_value(t, o._phase, .Await_Client_Finished)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
		testing.expect_value(t, certificate_destroy(store), nil)
	}
}

// The chain is sent whatever its signatures and whatever
// signature_algorithms_cert names (RFC 8446 section 4.4.2.2, as Go): only the
// leaf key's CertificateVerify scheme must be one the client offers (mode 9).
@(test)
server_sends_its_chain_whatever_signature_algorithms_cert_names :: proc(t: ^testing.T) {
	for mode in 0 ..< 10 {
		chain := #load("../../tests/testdata/credentials/pss-rsa-chain.pem")
		key := #load("../../tests/testdata/credentials/rsa2048.pem")
		if mode == 1 {
			chain = #load("../../tests/testdata/credentials/pss-ec-chain.pem")
			key = #load("../../tests/testdata/credentials/p256.pem")
		}
		if mode == 2 {
			chain = #load("../../tests/testdata/credentials/pss-salt20-chain.pem")
		}
		if mode == 3 {
			chain = #load("../../tests/testdata/credentials/pss-sha384-chain.pem")
		}
		if mode == 4 {
			chain = #load("../../tests/testdata/credentials/pss-mgf384-chain.pem")
		}
		if mode == 5 {
			chain = #load("../../tests/testdata/credentials/pss-wrong-issuer-chain.pem")
		}
		credential, ce := credential_create(chain, key, {}, context.allocator)
		testing.expect_value(t, ce, nil)
		assert(credential != nil)
		defer credential_destroy(&credential)
		metadata, me := credential_certificate_algorithms(credential, 0)
		testing.expect_value(t, me, nil)
		testing.expect_value(t, metadata.signature, .RSA_PSS)
		store, se := certificate_create({}, context.allocator)
		assert(se == nil)
		defer certificate_destroy(store)
		assert(certificate_publish(store, &credential) == nil)
		share := hello_test_share()
		base := hello_test_extensions(share[:])
		base[2].data = []u8{0, 4, 8, 4, 4, 3}
		exts: [6]Hello_Test_Extension
		copy(exts[:], base[:])
		exts[5] = {50, []u8{0, 2, 8, 4}}
		if mode == 6 {
			exts[5].data = []u8{0, 2, 4, 1}
		}
		if mode == 8 {
			exts[5].data = []u8{0, 2, 8, 9}
		}
		if mode == 9 {
			exts[2].data = []u8{0, 2, 4, 3}
		} 	// Key-specific CV scheme absent.
		storage: [1024]u8
		hello := hello_test_wire(storage[:], exts[:5 if mode == 7 else 6])
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		owner_test_ready(t, &o, &a, hello)
		e := engine_server_handshake_start_flight(&o, store, time.from_nanoseconds(1790000000 * 1000000000))
		good := mode != 9
		testing.expect_value(t, e, nil if good else Error(.Unsupported_Offer))
		before, _ := certificate_stats(store)
		testing.expect_value(t, before.active_leases, 1 if good else 0)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
		after, _ := certificate_stats(store)
		testing.expect_value(t, after.active_leases, 0)
	}
}

@(test)
server_flight_signing_cost :: proc(t: ^testing.T) {
	for large in ([]bool{false, true}) {
		store := flight_test_store(t, large)
		lease, e := certificate_acquire(store)
		assert(e == nil)
		before, after: posix.rusage
		assert(posix.getrusage(.SELF, &before) == {})
		started := time.tick_now()
		for _ in 0 ..< 3 {
			output: [512]u8
			digest: [32]u8
			digest[0] = 153
			prior := context.allocator
			context.allocator = mem.panic_allocator()
			n, se := certificate_test_sign_digest_pss_sha256(store, lease, digest, output[:])
			context.allocator = prior
			testing.expect(t, se == nil && n == (512 if large else 256))
		}
		elapsed := time.tick_since(started)
		assert(posix.getrusage(.SELF, &after) == {})
		user :=
			i64(after.ru_utime.tv_sec - before.ru_utime.tv_sec) * 1000000 +
			i64(after.ru_utime.tv_usec - before.ru_utime.tv_usec)
		system :=
			i64(after.ru_stime.tv_sec - before.ru_stime.tv_sec) * 1000000 +
			i64(after.ru_stime.tv_usec - before.ru_stime.tv_usec)
		fmt.printf(
			"RSA%d 3 signatures: user_cpu_us=%d system_cpu_us=%d wall=%v; context allocator=panic; fixed output=512\n",
			4096 if large else 2048,
			user,
			system,
			elapsed,
		)
		assert(certificate_release(store, &lease) == nil)
		assert(certificate_destroy(store) == nil)
	}
}

// A ClientHello naming server (SNI, none when empty) and offering protos (ALPN)
// and, when given, the signature_algorithms list schemes (length included)
// instead of hello_test_signatures.
select_test_hello :: proc(dst: []u8, server: string, protos: []string, schemes: []u8 = nil) -> []u8 {
	share := hello_test_share()
	base := hello_test_extensions(share[:])
	extensions: [8]Hello_Test_Extension
	copy(extensions[:], base[:])
	if schemes != nil {
		assert(extensions[2].kind == 13)
		extensions[2].data = schemes
	}
	// The chain's signatures: RSA PKCS#1 SHA-256, as flight_test_hello.
	signatures := [4]u8{0, 2, 4, 1}
	extensions[len(base)] = {50, signatures[:]}
	count := len(base) + 1
	name: [300]u8
	if server != "" {
		n := len(server)
		name[0], name[1] = u8((n + 3) >> 8), u8(n + 3)
		name[2] = 0
		name[3], name[4] = u8(n >> 8), u8(n)
		copy(name[5:], server)
		extensions[count] = {0, name[:5 + n]}
		count += 1
	}
	alpn: [300]u8
	if len(protos) > 0 {
		at := 2
		for p in protos {
			alpn[at] = u8(len(p))
			copy(alpn[at + 1:], p)
			at += 1 + len(p)
		}
		alpn[0], alpn[1] = u8((at - 2) >> 8), u8(at - 2)
		extensions[count] = {16, alpn[:at]}
		count += 1
	}
	return hello_test_wire(dst, extensions[:count])
}

select_test_certificate :: proc(chain, key: []u8) -> ^Certificate {
	cert, error := certificate_from_pem(chain, key)
	assert(error == nil)
	return cert
}

// Runs the flight that start_flight queued and returns whether its
// Certificate message carries the leaf of cert.
select_test_served :: proc(t: ^testing.T, o: ^Server_Handshake, cert: ^Certificate) -> bool {
	leaf, de := certificate_der(cert, 0)
	assert(de == nil)
	defer delete(leaf)
	sent: [dynamic]u8
	defer delete(sent)
	for _ in 0 ..< 100 {
		event, _ := engine_server_handshake_peek(o)
		if event.kind == .None || event.kind == .Fatal {
			break
		}
		if event.kind == .Handshake_Bytes {
			append(&sent, ..event.bytes)
		}
		testing.expect_value(t, engine_server_handshake_accept(o, event.id), nil)
	}
	return o._phase == .Await_Client_Finished && bytes.contains(sent[:], leaf)
}

// Two certificates: the one whose leaf names the server the client asks for
// is served; with no match, or no name, the first (Go's getCertificate).
@(test)
server_selects_the_certificate_that_names_the_server :: proc(t: ^testing.T) {
	// synthetic.invalid and second.invalid.
	synthetic := select_test_certificate(
		#load("../../tests/testdata/credentials/rsa2048-valid.pem"),
		#load("../../tests/testdata/credentials/rsa2048.pem"),
	)
	defer certificate_destroy(synthetic)
	// localhost.
	localhost := select_test_certificate(
		#load("../../tests/testdata/mtls/server.pem"),
		#load("../../tests/testdata/mtls/server-key.pem"),
	)
	defer certificate_destroy(localhost)
	certificates := []^Certificate{synthetic, localhost}
	cases := [?]struct {
		name:     string,
		expected: ^Certificate,
	}{{"localhost", localhost}, {"second.invalid", synthetic}, {"other.example", synthetic}, {"", synthetic}}
	for c in cases {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		storage: [1024]u8
		owner_test_ready(t, &o, &a, select_test_hello(storage[:], c.name, nil))
		selected := server_handshake_select_certificate(&o, certificates, nil, nil)
		testing.expectf(t, selected == c.expected, "%q", c.name)
		testing.expect_value(t, engine_server_handshake_start_flight(&o, selected, time.from_nanoseconds(1790000000 * 1000000000)), nil)
		testing.expectf(t, select_test_served(t, &o, c.expected), "%q", c.name)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}

	// One certificate is served whatever the client asks for.
	a := Owner_Test_Audit {
		backing = context.allocator,
	}
	o: Server_Handshake
	storage: [1024]u8
	owner_test_ready(t, &o, &a, select_test_hello(storage[:], "localhost", nil))
	testing.expect(t, server_handshake_select_certificate(&o, certificates[:1], nil, nil) == synthetic)
	engine_server_handshake_destroy(&o)
	owner_test_clean(t, &a)
}

// RFC 8446 section 4.4.2.2: among the certificates that name the server, the
// one whose key signs with a scheme the client offers is served (Go's
// SupportsCertificate); configuration order breaks a tie, and with none usable
// the first that names the server is chosen and its flight fails.
@(test)
server_selects_the_certificate_the_client_can_verify :: proc(t: ^testing.T) {
	// Both name synthetic.invalid.
	ecdsa := select_test_certificate(
		#load("../../tests/testdata/credentials/p256-valid.pem"),
		#load("../../tests/testdata/credentials/p256.pem"),
	)
	defer certificate_destroy(ecdsa)
	rsa := select_test_certificate(
		#load("../../tests/testdata/credentials/rsa2048-valid.pem"),
		#load("../../tests/testdata/credentials/rsa2048.pem"),
	)
	defer certificate_destroy(rsa)
	// localhost, RSA 2048.
	localhost := select_test_certificate(
		#load("../../tests/testdata/mtls/server.pem"),
		#load("../../tests/testdata/mtls/server-key.pem"),
	)
	defer certificate_destroy(localhost)
	// synthetic.invalid, a second P-256 key.
	other := select_test_certificate(
		#load("../../tests/testdata/credentials/p256-other-valid.pem"),
		#load("../../tests/testdata/credentials/p256-other.pem"),
	)
	defer certificate_destroy(other)
	pss := [?]u8{0, 2, 0x08, 0x04}
	p256 := [?]u8{0, 2, 0x04, 0x03}
	both := [?]u8{0, 4, 0x04, 0x03, 0x08, 0x04}
	now := time.from_nanoseconds(1790000000 * 1000000000)
	cases := [?]struct {
		name:         string,
		server:       string,
		certificates: []^Certificate,
		schemes:      []u8,
		expected:     ^Certificate,
		flight:       Error,
	}{
		{"ECDSA first, client offers PSS", "synthetic.invalid", {ecdsa, rsa}, pss[:], rsa, nil},
		{"RSA first, client offers P-256", "synthetic.invalid", {rsa, ecdsa}, p256[:], ecdsa, nil},
		{"both offered, configuration order", "synthetic.invalid", {ecdsa, rsa}, both[:], ecdsa, nil},
		{"both offered, configuration order reversed", "synthetic.invalid", {rsa, ecdsa}, both[:], rsa, nil},
		{"no SNI, client offers PSS", "", {ecdsa, rsa}, pss[:], rsa, nil},
		{"no SNI, client offers P-256", "", {rsa, ecdsa}, p256[:], ecdsa, nil},
		// The usable key does not name the server: the name wins the fallback.
		{"name over scheme", "synthetic.invalid", {localhost, ecdsa}, pss[:], ecdsa, Server_Handshake_Error.Unsupported_Offer},
		{"neither usable", "synthetic.invalid", {ecdsa, other}, pss[:], ecdsa, Server_Handshake_Error.Unsupported_Offer},
		{"neither usable, no SNI", "", {other, ecdsa}, pss[:], other, Server_Handshake_Error.Unsupported_Offer},
	}
	for c in cases {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		storage: [1024]u8
		owner_test_ready(t, &o, &a, select_test_hello(storage[:], c.server, nil, c.schemes))
		selected := server_handshake_select_certificate(&o, c.certificates, nil, nil)
		testing.expectf(t, selected == c.expected, "%s", c.name)
		e := engine_server_handshake_start_flight(&o, selected, now)
		testing.expectf(t, e == c.flight, "%s: %v", c.name, e)
		if c.flight == nil {
			testing.expectf(t, select_test_served(t, &o, c.expected), "%s", c.name)
		}
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
}

// client_hello_supports_certificate: the name (when the client gave one) and
// the CertificateVerify scheme must both fit.
@(test)
client_hello_supports_certificate_checks_the_name_and_the_scheme :: proc(t: ^testing.T) {
	ecdsa := select_test_certificate(
		#load("../../tests/testdata/credentials/p256-valid.pem"),
		#load("../../tests/testdata/credentials/p256.pem"),
	)
	defer certificate_destroy(ecdsa)
	rsa := select_test_certificate(
		#load("../../tests/testdata/credentials/rsa2048-valid.pem"),
		#load("../../tests/testdata/credentials/rsa2048.pem"),
	)
	defer certificate_destroy(rsa)
	pss := []u16{0x0804}
	p256 := []u16{0x0403}
	hello := Client_Hello_Info {
		server_name       = "synthetic.invalid",
		signature_schemes = pss,
	}
	testing.expect(t, client_hello_supports_certificate(&hello, rsa))
	testing.expect(t, !client_hello_supports_certificate(&hello, ecdsa))
	hello.signature_schemes = p256
	testing.expect(t, client_hello_supports_certificate(&hello, ecdsa))
	testing.expect(t, !client_hello_supports_certificate(&hello, rsa))
	hello.server_name = "other.example"
	testing.expect(t, !client_hello_supports_certificate(&hello, ecdsa))
	hello.server_name = ""
	testing.expect(t, client_hello_supports_certificate(&hello, ecdsa))
	hello.signature_schemes = nil
	testing.expect(t, !client_hello_supports_certificate(&hello, ecdsa))
	testing.expect(t, !client_hello_supports_certificate(&hello, nil))
	testing.expect(t, !client_hello_supports_certificate(nil, ecdsa))
}

Select_Test_Chooser :: struct {
	calls:       int,
	server_name: [64]u8,
	name_size:   int,
	protos:      [4][16]u8,
	proto_sizes: [4]int,
	proto_count: int,
	schemes:     int,
	answer:      ^Certificate,
}

select_test_get_certificate :: proc(hello: ^Client_Hello_Info, user: rawptr) -> ^Certificate {
	chooser := cast(^Select_Test_Chooser)user
	chooser.calls += 1
	chooser.name_size = copy(chooser.server_name[:], hello.server_name)
	chooser.proto_count = min(len(hello.supported_protos), len(chooser.protos))
	for i in 0 ..< chooser.proto_count {
		chooser.proto_sizes[i] = copy(chooser.protos[i][:], hello.supported_protos[i])
	}
	chooser.schemes = len(hello.signature_schemes)
	return chooser.answer
}

// get_certificate is called with the ClientHello and what it returns is
// served; nil falls back to the certificates, and with none the handshake
// fails with No_Certificates.
@(test)
server_get_certificate_chooses_from_the_client_hello :: proc(t: ^testing.T) {
	synthetic := select_test_certificate(
		#load("../../tests/testdata/credentials/rsa2048-valid.pem"),
		#load("../../tests/testdata/credentials/rsa2048.pem"),
	)
	defer certificate_destroy(synthetic)
	localhost := select_test_certificate(
		#load("../../tests/testdata/mtls/server.pem"),
		#load("../../tests/testdata/mtls/server-key.pem"),
	)
	defer certificate_destroy(localhost)
	now := time.from_nanoseconds(1790000000 * 1000000000)

	// The callback's choice is served, over the configured certificate.
	{
		chooser := Select_Test_Chooser {
			answer = localhost,
		}
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		storage: [1024]u8
		owner_test_ready(t, &o, &a, select_test_hello(storage[:], "other.example", {"h2", "http/1.1"}))
		selected := server_handshake_select_certificate(&o, {synthetic}, select_test_get_certificate, &chooser)
		testing.expect(t, selected == localhost)
		testing.expect_value(t, chooser.calls, 1)
		testing.expect_value(t, string(chooser.server_name[:chooser.name_size]), "other.example")
		testing.expect_value(t, chooser.proto_count, 2)
		testing.expect_value(t, string(chooser.protos[0][:chooser.proto_sizes[0]]), "h2")
		testing.expect_value(t, string(chooser.protos[1][:chooser.proto_sizes[1]]), "http/1.1")
		testing.expect_value(t, chooser.schemes, len(hello_test_signatures) / 2 - 1)
		testing.expect_value(t, engine_server_handshake_start_flight(&o, selected, now), nil)
		testing.expect(t, select_test_served(t, &o, localhost))
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}

	// Nil falls back to the certificates; a ClientHello without a name does
	// not call it while there are certificates.
	for name in ([]string{"other.example", ""}) {
		chooser: Select_Test_Chooser
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		storage: [1024]u8
		owner_test_ready(t, &o, &a, select_test_hello(storage[:], name, nil))
		selected := server_handshake_select_certificate(&o, {synthetic}, select_test_get_certificate, &chooser)
		testing.expect(t, selected == synthetic)
		testing.expect_value(t, chooser.calls, 1 if name != "" else 0)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}

	// Nil with no certificates: the handshake fails, saying so.
	{
		chooser: Select_Test_Chooser
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		storage: [1024]u8
		owner_test_ready(t, &o, &a, select_test_hello(storage[:], "", nil))
		selected := server_handshake_select_certificate(&o, nil, select_test_get_certificate, &chooser)
		testing.expect(t, selected == nil)
		testing.expect_value(t, chooser.calls, 1)
		e := engine_server_handshake_start_flight(&o, selected, now)
		testing.expect_value(t, e, Certificate_Error.No_Certificates)
		testing.expect_value(t, server_handshake_error(e), Certificate_Error.No_Certificates)
		event, _ := engine_server_handshake_peek(&o)
		testing.expect_value(t, event.kind, .Fatal)
		testing.expect_value(t, event.error, Certificate_Error.No_Certificates)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
}

// A ticket records the cipher suite of the connection that issued it, and
// 0-RTT is accepted only under that suite (RFC 8446 section 4.2.10). The same
// ticket under another SHA-256 suite still resumes, without early data.
@(test)
server_accepts_early_data_only_under_the_tickets_cipher_suite :: proc(t: ^testing.T) {
	identity := mtls_store(t, #load("../../tests/testdata/mtls/server.pem"), #load("../../tests/testdata/mtls/server-key.pem"))
	defer certificate_destroy(identity)
	for other_suite in ([]bool{false, true}) {
		keys: Server_Ticket_Keys
		assert(engine_server_ticket_keys_init(&keys) == .None)
		defer server_ticket_keys_close(&keys)
		replay: Anti_Replay
		assert(engine_anti_replay_init(&replay, 1) == .None)
		defer anti_replay_close(&replay)
		profile := [1]u8{1}
		early := Server_Early_Data_Config {
			replay     = &replay,
			profile    = profile[:],
			compatible = early_test_compatible,
			max_age    = time.Minute,
		}
		tickets := Server_Ticket_Config {
			keys         = &keys,
			lifetime     = time.Hour,
			policy_epoch = 1,
			early_data   = &early,
		}
		config := SERVER_HANDSHAKE_DEFAULT_CONFIG
		config.tickets = &tickets
		scope := Quic_Session_Scope {
			server_name = "localhost",
			profile     = profile[:],
		}
		session := early_test_ticket(identity, config, scope)
		defer session_clear(&session)
		testing.expect_value(t, session.ticket_len, TICKET_WIRE_SIZE)
		now := time.now()
		claims: Server_Ticket_Claims
		defer crypto.zero_explicit(&claims, size_of(claims))
		testing.expect(t, server_ticket_crypt(&tickets, &claims, session.ticket[:TICKET_WIRE_SIZE], false, now))
		testing.expect_value(t, claims.cipher, u16(Cipher_Suite.TLS_AES_128_GCM_SHA256))
		if other_suite {
			// As if a ChaCha20-Poly1305 connection had issued it.
			claims.cipher = u16(Cipher_Suite.TLS_CHACHA20_POLY1305_SHA256)
			testing.expect(t, server_ticket_crypt(&tickets, &claims, session.ticket[:TICKET_WIRE_SIZE], true, now))
		}
		storage: [4096]u8
		hello := early_test_hello(storage[:], &session, scope, true)
		owner: Server_Handshake
		testing.expect_value(t, early_test_admit(&owner, config, identity, hello, now), nil)
		testing.expect(t, owner._resumed)
		testing.expect_value(t, server_handshake_early_accepted(&owner), !other_suite)
		if !other_suite {
			event, _ := engine_server_handshake_peek(&owner)
			testing.expect_value(t, event.kind, .Early_Traffic_Secret)
			testing.expect_value(t, event.cipher, Cipher_Suite.TLS_AES_128_GCM_SHA256)
		}
		engine_server_handshake_abort(&owner)
		engine_server_handshake_destroy(&owner)
	}
}

// Tickets are sealed and opened at the time the caller gives, which may be a
// fixed current_time far from the system clock, and tolerate a time a little
// behind the latest seen (two handshakes that read the clock in one order and
// take the keys' lock in the other). A clock further back is refused.
@(test)
server_tickets_follow_the_callers_clock :: proc(t: ^testing.T) {
	keys: Server_Ticket_Keys
	assert(engine_server_ticket_keys_init(&keys) == .None)
	defer server_ticket_keys_close(&keys)
	config := Server_Ticket_Config {
		keys     = &keys,
		lifetime = time.Hour,
	}
	fixed := time.time_add(time.now(), -365 * 24 * time.Hour)
	claims := Server_Ticket_Claims {
		issued  = time.to_unix_seconds(fixed),
		expires = time.to_unix_seconds(fixed) + 3600,
		cipher  = u16(Cipher_Suite.TLS_CHACHA20_POLY1305_SHA256),
	}
	wire: [TICKET_WIRE_SIZE]u8
	testing.expect(t, server_ticket_crypt(&config, &claims, wire[:], true, fixed))
	opened: Server_Ticket_Claims
	testing.expect(t, server_ticket_crypt(&config, &opened, wire[:], false, fixed))
	testing.expect_value(t, opened.cipher, claims.cipher)
	testing.expect_value(t, opened.issued, claims.issued)

	behind := time.time_add(fixed, -30 * time.Second)
	testing.expect(t, server_ticket_crypt(&config, &opened, wire[:], false, behind))
	testing.expect(t, server_ticket_crypt(&config, &opened, wire[:], false, fixed))
	far_behind := time.time_add(fixed, -2 * time.Minute)
	testing.expect(t, !server_ticket_crypt(&config, &opened, wire[:], false, far_behind))
	testing.expect_value(t, engine_server_ticket_keys_rotate(&keys, far_behind), Server_Ticket_Error.Clock)
	testing.expect_value(t, engine_server_ticket_keys_rotate(&keys, behind), Server_Ticket_Error.None)
	// The rotated key still opens the ticket it sealed.
	testing.expect(t, server_ticket_crypt(&config, &opened, wire[:], false, fixed))
}

// The NewSessionTicket carries the handshake's own time (start_flight's now),
// not the system clock's, so a host with a fixed current_time can resume.
@(test)
server_issues_tickets_at_the_handshakes_time :: proc(t: ^testing.T) {
	identity := mtls_store(t, #load("../../tests/testdata/mtls/server.pem"), #load("../../tests/testdata/mtls/server-key.pem"))
	defer certificate_destroy(identity)
	keys: Server_Ticket_Keys
	assert(engine_server_ticket_keys_init(&keys) == .None)
	defer server_ticket_keys_close(&keys)
	tickets := Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
	}
	config := SERVER_HANDSHAKE_DEFAULT_CONFIG
	config.tickets = &tickets
	scope := Quic_Session_Scope {
		server_name = "localhost",
	}
	// Inside the mtls fixtures' validity, years from the system clock.
	fixed := time.from_nanoseconds(1790000000 * 1000000000)
	owner: Server_Handshake
	defer engine_server_handshake_destroy(&owner)
	storage: [4096]u8
	hello := early_test_hello(storage[:], nil, scope, false)
	testing.expect_value(t, early_test_admit(&owner, config, identity, hello, fixed), nil)
	for _ in 0 ..< 100 {
		event, _ := engine_server_handshake_peek(&owner)
		if event.kind == .None {
			break
		}
		testing.expect(t, event.kind != .Fatal)
		assert(engine_server_handshake_accept(&owner, event.id) == nil)
	}
	finished: [36]u8
	_, e := finished_encode(finished[:], server_test_client_secret(&owner), transcript_snapshot(&owner._transcript))
	assert(e == nil)
	_, _, fe := engine_server_handshake_feed(&owner, .Handshake, finished[:])
	testing.expect_value(t, fe, nil)
	event, _ := engine_server_handshake_peek(&owner)
	testing.expect(t, event.kind == .Handshake_Bytes && event.level == .Application)
	testing.expect_value(t, owner._resumption.claims.issued, time.to_unix_seconds(fixed))
}

// A server with tickets and 0-RTT, and a session it issued for "localhost".
Psk_Test_Server :: struct {
	keys:    Server_Ticket_Keys,
	replay:  Anti_Replay,
	profile: [1]u8,
	early:   Server_Early_Data_Config,
	tickets: Server_Ticket_Config,
	config:  Server_Handshake_Config,
	scope:   Quic_Session_Scope,
	session: Session,
}

psk_test_server :: proc(s: ^Psk_Test_Server, identity: ^Certificate) {
	assert(engine_server_ticket_keys_init(&s.keys) == .None)
	assert(engine_anti_replay_init(&s.replay, 4) == .None)
	s.profile = {1}
	s.early = {
		replay     = &s.replay,
		profile    = s.profile[:],
		compatible = early_test_compatible,
		max_age    = time.Minute,
	}
	s.tickets = {
		keys         = &s.keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
		early_data   = &s.early,
	}
	s.config = SERVER_HANDSHAKE_DEFAULT_CONFIG
	s.config.tickets = &s.tickets
	s.scope = {
		server_name = "localhost",
		profile     = s.profile[:],
	}
	s.session = early_test_ticket(identity, s.config, s.scope)
}

psk_test_server_close :: proc(s: ^Psk_Test_Server) {
	session_clear(&s.session)
	anti_replay_close(&s.replay)
	server_ticket_keys_close(&s.keys)
}

// Admits hello at now and reports whether it resumed and accepted 0-RTT.
psk_test_admit :: proc(
	t: ^testing.T,
	s: ^Psk_Test_Server,
	identity: ^Certificate,
	hello: []u8,
	now: time.Time,
) -> (
	resumed, early: bool,
	index: u16,
) {
	owner: Server_Handshake
	defer engine_server_handshake_destroy(&owner)
	defer engine_server_handshake_abort(&owner)
	testing.expect_value(t, early_test_admit(&owner, s.config, identity, hello, now), nil)
	if owner._resumption != nil {
		index = owner._resumption.selected_index
	}
	return owner._resumed, server_handshake_early_accepted(&owner), index
}

// RFC 8446 section 4.2.9: the server's tickets resume with psk_dhe_ke, so a
// client that advertised no psk_key_exchange_modes, or psk_ke alone, is sent
// no NewSessionTicket (the section's SHOULD NOT, as Go's server does): the
// handshake completes with no resumption state at all. One that lists
// psk_dhe_ke gets the ticket.
@(test)
server_issues_no_ticket_without_psk_dhe_ke :: proc(t: ^testing.T) {
	identity := mtls_store(t, #load("../../tests/testdata/mtls/server.pem"), #load("../../tests/testdata/mtls/server-key.pem"))
	defer certificate_destroy(identity)
	keys: Server_Ticket_Keys
	assert(engine_server_ticket_keys_init(&keys, time.Hour) == .None)
	defer server_ticket_keys_close(&keys)
	ticket := Server_Ticket_Config {
		keys         = &keys,
		lifetime     = time.Hour,
		policy_epoch = 1,
	}
	config := SERVER_HANDSHAKE_DEFAULT_CONFIG
	config.tickets = &ticket
	for mode in 0 ..< 3 {
		owner: Server_Handshake
		assert(engine_server_handshake_init(&owner, config, context.allocator) == nil)
		defer engine_server_handshake_destroy(&owner)
		wire: [1024]u8
		hello, _ := flight_test_hello(wire[:], psk_modes = mode > 0)
		if mode == 1 {
			// psk_ke alone: the extension is the last one, its mode its last byte.
			at := resumption_extension_offset(hello, EXTENSION_PSK_MODES)
			assert(at >= 0 && hello[at + 5] == PSK_DHE_KE)
			hello[at + 5] = 0
		}
		_, _, e := engine_server_handshake_feed(&owner, .Initial, hello)
		testing.expect_value(t, e, nil)
		event, _ := engine_server_handshake_peek(&owner)
		assert(engine_server_handshake_accept(&owner, event.id) == nil)
		testing.expect_value(t, engine_server_handshake_start_flight(&owner, identity, time.now()), nil)
		for _ in 0 ..< 100 {
			event, _ = engine_server_handshake_peek(&owner)
			if event.kind == .None {
				break
			}
			assert(event.kind != .Fatal)
			assert(engine_server_handshake_accept(&owner, event.id) == nil)
		}
		testing.expectf(t, (owner._resumption != nil) == (mode == 2), "mode %d: resumption state %v", mode, owner._resumption != nil)
		finished: [36]u8
		_, fe := finished_encode(finished[:], server_test_client_secret(&owner), transcript_snapshot(&owner._transcript))
		assert(fe == nil)
		_, _, e = engine_server_handshake_feed(&owner, .Handshake, finished[:])
		testing.expect_value(t, e, nil)
		event, _ = engine_server_handshake_peek(&owner)
		if mode == 2 {
			testing.expectf(t, event.kind == .Handshake_Bytes && event.level == .Application, "mode %d: %v", mode, event.kind)
			assert(engine_server_handshake_accept(&owner, event.id) == nil)
			event, _ = engine_server_handshake_peek(&owner)
		}
		testing.expectf(t, event.kind == .Complete, "mode %d: %v", mode, event.kind)
		assert(engine_server_handshake_accept(&owner, event.id) == nil)
		testing.expect_value(t, owner._stats.live_bytes, 0)
	}
}

// RFC 8446 section 6.2: a Certificate or CertificateVerify whose body is
// shorter than its smallest well-formed value is the client's decode_error,
// not a limit of the server's; one past the server's cap is Limit_Exceeded.
@(test)
server_short_client_authentication_message_is_malformed :: proc(t: ^testing.T) {
	roots: Cert_Pool
	defer cert_pool_destroy(&roots)
	if added, roots_error := engine_cert_pool_parse(&roots, #load("../../tests/testdata/mtls/root.pem")); !added || roots_error != nil {
		panic("the trust roots did not load")
	}
	policy := Client_Auth_Config {
		client_auth = .Require_And_Verify_Client_Cert,
		client_cas  = roots.roots[:roots.count],
	}
	config := SERVER_HANDSHAKE_DEFAULT_CONFIG
	config.client_auth = &policy
	Row :: struct {
		header: [4]u8,
		error:  Error,
	}
	rows := [?]Row {
		{{11, 0, 0, 2}, .Malformed_Message},
		{{11, 0, 0, 0}, .Malformed_Message},
		{{11, 0x7f, 0xff, 0xff}, .Limit_Exceeded},
		{{11, 0, 0, 4}, nil},
	}
	for row in rows {
		owner: Server_Handshake
		assert(engine_server_handshake_init(&owner, config, context.allocator) == nil)
		defer engine_server_handshake_destroy(&owner)
		owner._phase = .Await_Client_Finished
		header := row.header
		n, status, e := engine_server_handshake_feed(&owner, .Handshake, header[:])
		testing.expectf(t, e == row.error, "% x: %v", header[:], e)
		if row.error != nil {
			testing.expectf(t, status == .Terminal && n == 4, "% x: %v after %d", header[:], status, n)
			testing.expect_value(t, owner._phase, .Failed)
		} else {
			testing.expectf(t, status == .Need_Input, "% x: %v", header[:], status)
		}
		engine_server_handshake_abort(&owner)
	}
}

// RFC 8446 §4.2.9: a PSK is usable only in a mode the client offers, and the
// server supports psk_dhe_ke alone. A ClientHello that offers only psk_ke
// gets a full handshake (no binder is checked, so the edited mode needs none).
@(test)
server_psk_ke_only_falls_back_to_a_full_handshake :: proc(t: ^testing.T) {
	identity := mtls_store(t, #load("../../tests/testdata/mtls/server.pem"), #load("../../tests/testdata/mtls/server-key.pem"))
	defer certificate_destroy(identity)
	s := new(Psk_Test_Server)
	defer free(s)
	psk_test_server(s, identity)
	defer psk_test_server_close(s)
	for mode in ([]u8{PSK_DHE_KE, 0}) {
		bytes: [4096]u8
		hello := early_test_hello(bytes[:], &s.session, s.scope, false)
		at := resumption_extension_offset(hello, EXTENSION_PSK_MODES)
		testing.expect(t, at >= 0 && hello_u16(hello, at + 2) == 2 && hello[at + 4] == 1)
		hello[at + 5] = mode
		resumed, _, _ := psk_test_admit(t, s, identity, hello, time.now())
		testing.expectf(t, resumed == (mode == PSK_DHE_KE), "mode %d: resumed %v", mode, resumed)
	}
}

// RFC 8446 §8.3: 0-RTT needs the ticket age the client reports to agree with
// the server's view. Past the 10 s window the PSK still resumes, without
// early data; inside it early data is accepted.
@(test)
server_ticket_age_skew_refuses_early_data_but_resumes :: proc(t: ^testing.T) {
	identity := mtls_store(t, #load("../../tests/testdata/mtls/server.pem"), #load("../../tests/testdata/mtls/server-key.pem"))
	defer certificate_destroy(identity)
	for skew in ([]time.Duration{8 * time.Second, 11 * time.Second}) {
		s := new(Psk_Test_Server)
		defer free(s)
		psk_test_server(s, identity)
		defer psk_test_server_close(s)
		bytes: [4096]u8
		hello := early_test_hello(bytes[:], &s.session, s.scope, true)
		resumed, early, _ := psk_test_admit(t, s, identity, hello, time.time_add(time.now(), skew))
		testing.expectf(t, resumed, "skew %v: not resumed", skew)
		testing.expectf(t, early == (skew < 10 * time.Second), "skew %v: early data %v", skew, early)
	}
}

// Rebuilds hello's pre_shared_key with an unknown identity in front of the
// real one and signs the real one's binder over the new truncated hello.
psk_test_second_identity :: proc(dst, hello: []u8, psk: [32]u8) -> []u8 {
	layout, valid := client_hello_layout_decode(hello)
	assert(valid)
	psk_at := resumption_last_extension_offset(hello)
	assert(psk_at >= 0 && hello_u16(hello, psk_at) == EXTENSION_PRE_SHARED_KEY)
	identities := hello[psk_at + 6:][:hello_u16(hello, psk_at + 4)]
	bogus := [?]u8{0, 16, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0, 0, 0, 0}
	at := psk_at
	copy(dst, hello[:psk_at])
	ids := len(bogus) + len(identities)
	binders := 2 * (1 + RESUMPTION_BINDER_LEN)
	resumption_put_u16(dst, &at, EXTENSION_PRE_SHARED_KEY)
	resumption_put_u16(dst, &at, u16(2 + ids + 2 + binders))
	resumption_put_u16(dst, &at, u16(ids))
	at += copy(dst[at:], bogus[:])
	at += copy(dst[at:], identities)
	resumption_put_u16(dst, &at, u16(binders))
	dst[at] = RESUMPTION_BINDER_LEN
	at += 1
	for i in 0 ..< RESUMPTION_BINDER_LEN {dst[at + i] = 0xee}
	at += RESUMPTION_BINDER_LEN
	dst[at] = RESUMPTION_BINDER_LEN
	at += 1
	at += RESUMPTION_BINDER_LEN
	retry_put_u24(dst, 1, at - 4)
	retry_put_u16(dst, layout.extensions_length_offset, u16(at - layout.extensions_offset))
	// The binder transcript stops before the binders vector.
	transcript: Handshake_Transcript
	transcript_init(&transcript)
	transcript_update(&transcript, dst[:at - 2 - binders])
	digest := transcript_snapshot(&transcript)
	key := resumption_binder_key(psk)
	defer crypto.zero_explicit(&key, size_of(key))
	schedule_finished_mac(.SHA256, key[:], digest[:], dst[at - RESUMPTION_BINDER_LEN:at])
	return dst[:at]
}

// RFC 8446 §4.2.10: 0-RTT uses the first PSK identity. A valid ticket offered
// second resumes the connection but never admits early data.
@(test)
server_early_data_needs_the_first_psk_identity :: proc(t: ^testing.T) {
	identity := mtls_store(t, #load("../../tests/testdata/mtls/server.pem"), #load("../../tests/testdata/mtls/server-key.pem"))
	defer certificate_destroy(identity)
	for second in ([]bool{false, true}) {
		s := new(Psk_Test_Server)
		defer free(s)
		psk_test_server(s, identity)
		defer psk_test_server_close(s)
		bytes, rebuilt: [4096]u8
		hello := early_test_hello(bytes[:], &s.session, s.scope, true)
		if second {
			hello = psk_test_second_identity(rebuilt[:], hello, s.session.psk)
		}
		resumed, early, index := psk_test_admit(t, s, identity, hello, time.now())
		testing.expectf(t, resumed, "second %v: not resumed", second)
		testing.expectf(t, index == (1 if second else 0), "second %v: selected %d", second, index)
		testing.expectf(t, early == !second, "second %v: early data %v", second, early)
	}
}

// RFC 8446 section 4.3.2: the CertificateRequest's signature_algorithms is
// what the server verifies in the client's CertificateVerify. It lists every
// TLS 1.3 scheme the server checks (P-256, P-384, RSA-PSS-RSAE SHA-256/384/
// 512, Ed25519); signature_algorithms_cert adds PKCS#1 v1.5 for the chain
// (section 4.2.3). With only three schemes a client whose key is P-384 or
// signs with PSS-SHA384 had nothing to answer with.
@(test)
server_certificate_request_lists_every_verifiable_scheme :: proc(t: ^testing.T) {
	wire := SERVER_CERTIFICATE_REQUEST
	testing.expect_value(t, wire[0], u8(Handshake_Type.Certificate_Request))
	testing.expect_value(t, handshake_body_size(wire[:]) + 4, len(wire))
	testing.expect_value(t, wire[4], u8(0)) // Empty context.
	testing.expect_value(t, int(hello_u16(wire[:], 5)), len(wire) - 7)
	lists: [2][dynamic]Signature_Scheme
	defer {delete(lists[0]); delete(lists[1])}
	for at := 7; at < len(wire); {
		kind, size := hello_u16(wire[:], at), int(hello_u16(wire[:], at + 2))
		testing.expect_value(t, int(hello_u16(wire[:], at + 4)), size - 2)
		list := &lists[0] if kind == 13 else &lists[1]
		testing.expect(t, kind == 13 || kind == 50)
		for i := at + 6; i < at + 4 + size; i += 2 {
			append(list, Signature_Scheme(hello_u16(wire[:], i)))
		}
		at += 4 + size
	}
	testing.expect(t, slice_equal(lists[0][:], SERVER_CLIENT_VERIFY_SCHEMES))
	certificate_schemes := [?]Signature_Scheme{.Rsa_Pkcs1_Sha256, .Rsa_Pkcs1_Sha384, .Rsa_Pkcs1_Sha512}
	testing.expect_value(t, len(lists[1]), len(SERVER_CLIENT_VERIFY_SCHEMES) + len(certificate_schemes))
	for scheme in SERVER_CLIENT_VERIFY_SCHEMES {
		testing.expectf(t, signature_scheme_offered(lists[1][:], scheme), "%v for certificates", scheme)
	}
	for scheme in certificate_schemes {
		testing.expectf(t, signature_scheme_offered(lists[1][:], scheme), "%v for certificates", scheme)
		testing.expectf(t, !signature_scheme_offered(lists[0][:], scheme), "%v in a CertificateVerify", scheme)
	}

	// Each listed scheme verifies; one not listed is refused before the key.
	keys := new(Scheme_Test_Keys)
	defer free(keys)
	scheme_test_keys_init(keys)
	message: [dynamic]u8
	defer delete(message)
	for scheme in SIGNATURE_SCHEMES {
		owner := new(Server_Handshake)
		auth := new(Server_Client_Auth)
		owner._client_auth = auth
		transcript_init(&owner._transcript)
		transcript_update(&owner._transcript, transmute([]u8)string("client hello .. certificate"))
		digest_storage: [MAX_TRANSCRIPT_HASH_SIZE]u8
		probe := owner._transcript
		content_storage: [MAX_CERTIFICATE_VERIFY_INPUT_SIZE]u8
		content := certificate_verify_content(content_storage[:], transcript_hash(&probe, digest_storage[:]), false)
		scheme_test_sign(keys, scheme, content, &auth.certs, &message)
		verified := server_client_auth_verify_signature(owner, message[:])
		if signature_scheme_offered(SERVER_CLIENT_VERIFY_SCHEMES, scheme) {
			testing.expectf(t, verified == nil, "%v: %v", scheme, verified)
		} else {
			testing.expectf(t, verified == Authentication_Error.Unsupported_Signature_Scheme, "%v: %v", scheme, verified)
		}
		free(auth)
		free(owner)
	}
}

@(private)
slice_equal :: proc(a, b: []Signature_Scheme) -> bool {
	if len(a) != len(b) {return false}
	for value, i in a {if b[i] != value {return false}}
	return true
}

// RFC 8446 section 9.1: AES-256-GCM and ChaCha20-Poly1305 SHOULD be
// implemented. Over TCP the Compatible server takes any of the three suites
// the client offers; a QUIC ClientHello (it carries quic_transport_parameters,
// RFC 9001 section 8.2) keeps AES-128-GCM, the suite of the packet keys.
@(test)
server_compatible_offer_takes_every_suite_over_tcp :: proc(t: ^testing.T) {
	for suite in ([]Cipher_Suite{.TLS_AES_128_GCM_SHA256, .TLS_AES_256_GCM_SHA384, .TLS_CHACHA20_POLY1305_SHA256}) {
		for quic in ([]bool{false, true}) {
			storage: [1024]u8
			share := hello_test_share()
			base := hello_test_extensions(share[:])
			extensions: [6]Hello_Test_Extension
			copy(extensions[:], base[:])
			count := len(base)
			if quic {
				extensions[count] = {57, nil}
				count += 1
			}
			wire := hello_test_wire(storage[:], extensions[:count])
			// The suite after the GREASE one.
			wire[43], wire[44] = u8(u16(suite) >> 8), u8(suite)
			hello, status := server_client_hello_decode(wire)
			testing.expect_value(t, status, .None)
			testing.expect_value(t, hello.has_quic_transport_parameters, quic)
			selection, negotiated := server_client_hello_negotiate(hello)
			if quic && suite != .TLS_AES_128_GCM_SHA256 {
				testing.expectf(t, negotiated == .Unsupported, "%v over QUIC: %v", suite, negotiated)
			} else {
				testing.expectf(t, negotiated == .None && selection.cipher == suite, "%v quic=%v: %v %v", suite, quic, negotiated, selection.cipher)
			}
		}
	}
}

// Server_Handshake_Config.curve_preferences replaces the offer's groups, in
// its order: a curve the client listed without a share costs a
// HelloRetryRequest for it, as Go's CurvePreferences; empty keeps the offer.
@(test)
server_curve_preferences_choose_the_group :: proc(t: ^testing.T) {
	storage: [1024]u8
	hello_wire := Client_Hello{server_name = "example.com"}
	for &value, i in hello_wire.x25519_public_key {value = u8(i + 1)}
	n, e := client_hello_encode(storage[:], hello_wire)
	testing.expect_value(t, e, nil)
	hello, decoded := server_client_hello_decode(storage[:n])
	testing.expect_value(t, decoded, Server_Hello_Codec_Status.None)

	selection, status := server_client_hello_negotiate(hello)
	testing.expect_value(t, status, Server_Hello_Codec_Status.None)
	testing.expect_value(t, selection.group, Named_Group.X25519)

	p256 := []ecdh.Curve{.SECP256R1, .X25519}
	selection, status = server_client_hello_negotiate(hello, .Compatible, false, p256)
	testing.expect_value(t, status, Server_Hello_Codec_Status.Retry_Required)
	testing.expect_value(t, selection.group, Named_Group.Secp256r1)

	p384 := []ecdh.Curve{.SECP384R1}
	selection, status = server_client_hello_negotiate(hello, .Compatible, false, p384)
	testing.expect_value(t, status, Server_Hello_Codec_Status.Retry_Required)
	testing.expect_value(t, selection.group, Named_Group.Secp384r1)

	// A curve the client did not list is never chosen.
	x448 := []ecdh.Curve{.X448}
	_, status = server_client_hello_negotiate(hello, .Compatible, false, x448)
	testing.expect_value(t, status, Server_Hello_Codec_Status.Unsupported)
}

@(test)
ticket_and_anti_replay_errors_name_an_unavailable_clock :: proc(t: ^testing.T) {
	testing.expect_value(t, ticket_error(.Clock), Error(General_Error.Clock_Unavailable))
	testing.expect_value(t, anti_replay_error(.Clock), Error(General_Error.Clock_Unavailable))
}
