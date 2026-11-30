package tls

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
import credentials "credentials"
import credential_store "credentials/store"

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
	testing.expect_value(t, engine_server_handshake_init(o, SERVER_HANDSHAKE_DEFAULT_CONFIG, owner_test_allocator(a)), .None)
	n, status, e := engine_server_handshake_feed(o, .Initial, wire)
	testing.expect_value(t, n, len(wire))
	testing.expect_value(t, status, .Need_Event_Drain)
	testing.expect_value(t, e, .None)
	event, _ := engine_server_handshake_peek(o)
	testing.expect_value(t, event.kind, .Peer_Parameters)
	testing.expect_value(t, engine_server_handshake_accept(o, event.id), .None)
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
			{44, 128, nil, nil, .Compatible},
			{65537, 128, nil, nil, .Compatible},
			{65536, 0, nil, nil, .Compatible},
			{65536, 129, nil, nil, .Compatible},
		}) {
		testing.expect_value(t, engine_server_handshake_init(&o, config, context.allocator), .Invalid_Config)
		testing.expect(t, o._self == nil)
	}
	testing.expect_value(t, engine_server_handshake_init(&o, SERVER_HANDSHAKE_DEFAULT_CONFIG, {}), .Invalid_Config)
	testing.expect_value(t, engine_server_handshake_init(&o, SERVER_HANDSHAKE_DEFAULT_CONFIG, mem.nil_allocator()), .None)
	testing.expect_value(
		t,
		engine_server_handshake_init(&o, SERVER_HANDSHAKE_DEFAULT_CONFIG, context.allocator),
		.Invalid_State,
	)
	alias := o
	_, _, e := engine_server_handshake_feed(&alias, .Initial, nil)
	testing.expect_value(t, e, .Invalid_Owner)
	testing.expect_value(t, engine_server_handshake_destroy(&alias), .Invalid_Owner)
	testing.expect_value(t, engine_server_handshake_destroy(&o), .None)
	testing.expect_value(t, engine_server_handshake_destroy(&o), .None)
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
			.None,
		)
		prefix := make([]u8, split)
		copy(prefix, wire[:split])
		n, _, e := engine_server_handshake_feed(&o, .Initial, prefix)
		for &b in prefix {b = 0xdd}; delete(prefix)
		testing.expect_value(t, n, split)
		testing.expect_value(t, e, .None)
		if split < len(wire) {
			// Overwrite and free the remaining caller input after feed returns.
			input := make([]u8, len(wire) - split + 3)
			copy(input, wire[split:])
			input[len(input) - 1] = 0xff
			consumed, status, feed_error := engine_server_handshake_feed(&o, .Initial, input)
			testing.expect_value(t, consumed, len(wire) - split)
			testing.expect_value(t, status, .Need_Event_Drain)
			testing.expect_value(t, feed_error, .None)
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
		testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .None)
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
	config := Server_Handshake_Config{len(wire), 128, nil, nil, .Compatible}
	engine_server_handshake_init(&o, config, owner_test_allocator(&a))
	for i in 0 ..< len(wire) {
		n, status, e := engine_server_handshake_feed(&o, .Initial, wire[i:i + 1])
		testing.expect_value(t, n, 1)
		testing.expect_value(t, e, .None)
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
		testing.expect(t, e == .Limit || e == .Malformed)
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
	engine_server_handshake_init(&p, {len(wire) - 1, 128, nil, nil, .Compatible}, owner_test_allocator(&b))
	n, _, e := engine_server_handshake_feed(&p, .Initial, wire)
	testing.expect_value(t, n, 4)
	testing.expect_value(t, e, .Limit)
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
		.None,
	)
	event, _ := engine_server_handshake_peek(&o)
	bytes[4] = 0xee
	testing.expect_value(t, event.bytes[4], u8(0x12))
	testing.expect_value(t, transcript_snapshot(&o._transcript), before)
	testing.expect_value(t, server_handshake_publish(&o, {kind = .Complete}), .Invalid_State)
	testing.expect_value(t, engine_server_handshake_accept(&o, event.id + 1), .Invalid_Event)
	testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .None)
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
			.None,
		)
		key, _ := engine_server_handshake_peek(&o)
		testing.expect(t, key.id > event.id)
		testing.expect_value(t, key.direction, direction)
		for &v in secret[:] {v = 0}
		testing.expect_value(t, key.secret[0], u8(0x77))
		testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .Invalid_Event)
		testing.expect_value(t, key.secret[0], u8(0x77))
		testing.expect_value(t, engine_server_handshake_accept(&o, key.id), .None)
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
					server_handshake_fail(&o, .Unsupported)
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
						.None,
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
			testing.expect_value(t, e, .Allocation_Failed)
		} else {
			event, _ := engine_server_handshake_peek(&o)
			engine_server_handshake_accept(&o, event.id)
			testing.expect_value(
				t,
				server_handshake_publish(&o, {kind = .Handshake_Bytes, bytes = ([]u8){2, 0, 0, 0}}),
				.Allocation_Failed,
			)
		}
		fatal, _ := engine_server_handshake_peek(&o)
		testing.expect_value(t, fatal.kind, .Fatal)
		testing.expect_value(t, fatal.error, .Allocation_Failed)
		testing.expect_value(t, engine_server_handshake_accept(&o, fatal.id), .None)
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
			testing.expect_value(t, e, .Allocation_Failed)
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
		.None,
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
		.None,
	)
	event, _ := engine_server_handshake_peek(&o)
	testing.expect_value(t, len(event.bytes), 2048)
	testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .None)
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
		.Identity_Exhausted,
	)
	_, status, e := engine_server_handshake_feed(&o, .Initial, wire)
	testing.expect_value(t, status, .Terminal)
	testing.expect_value(t, e, .Identity_Exhausted)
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
				.Allocation_Failed,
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
	testing.expect_value(t, version, .Unsupported)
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
	legacy_offsets := []int{4, 38, 45, 46}
	for at in legacy_offsets { 	// legacy version, session length, compression length/value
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
	testing.expect_value(t, engine_server_handshake_init(o, SERVER_HANDSHAKE_DEFAULT_CONFIG, owner_test_allocator(a)), .None)
	n, _, e := engine_server_handshake_feed(o, .Initial, wire)
	testing.expect_value(t, n, len(wire))
	testing.expect_value(t, e, .None)
	event, _ := engine_server_handshake_peek(o)
	testing.expect_value(t, event.kind, .Peer_Parameters)
	return event.id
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
			alpn_protocols = []string{"\x00\xff", "h2"},
		}
		want := Server_Handshake_Error.None
		if mode == 1 {
			config.alpn_protocols = []string{"H2", "h2"}
		}
		if mode == 3 {
			config.require_alpn = true
			want = .No_Application_Protocol
		}
		if mode == 4 {
			config.alpn_protocols = []string{"http/1.1"}
			want = .No_Application_Protocol
		}
		if mode == 5 {
			config.alpn_protocols = nil
		} 	// Explicitly disabled extension support.
		if mode == 6 {
			config.alpn_protocols = []string{"h2", "h2"}
			want = .Invalid_Config
		}
		if mode == 7 {
			config.alpn_protocols = []string{""}
			want = .Invalid_Config
		}
		if mode == 8 {
			config.require_alpn = true
			config.alpn_protocols = nil
			want = .Invalid_Config
		}
		if mode == 9 {
			config.quic_transport_parameters = []u8{1}
			want = .Invalid_Config
		}
		testing.expect_value(t, engine_server_handshake_select_parameters(&o, id + 1, config), .Invalid_Event)
		testing.expect_value(t, engine_server_handshake_select_parameters(&o, id, config), want)
		if want == .None {
			p, e := engine_server_handshake_parameters(&o)
			testing.expect_value(t, e, .None)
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
			alpn_protocols = list[:count],
		}
		e := engine_server_handshake_select_parameters(&o, id, config)
		testing.expect_value(
			t,
			e,
			.Invalid_Config if mode == 1 || mode == 2 || mode == 5 else .No_Application_Protocol,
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
			alpn_protocols            = []string{string(name[:])},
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
			config.alpn_protocols = []string{"other"}
		}
		if mode == 9 {
			a.fail_at = 2
		}
		want := Server_Handshake_Error.None
		if mode == 1 {
			want = .Invalid_Config
		}
		if mode == 2 {
			want = .Limit
		}
		if mode == 3 || mode == 5 {
			want = .Malformed
		}
		if mode == 4 || mode == 7 {
			want = .No_Application_Protocol
		}
		if mode == 6 {
			want = .Unsupported
		}
		if mode == 9 {
			want = .Allocation_Failed
		}
		testing.expect_value(t, engine_server_handshake_select_parameters(&o, id, config), want)
		if want == .None {
			p, e := engine_server_handshake_parameters(&o)
			testing.expect_value(t, e, .None)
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
			testing.expect_value(t, server_parameters_extensions(&o), .None)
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
			testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .None)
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
	defer credential_store.destroy(&store)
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
				{mode = .QUIC, alpn_protocols = []string{"opaque"}, quic_transport_parameters = []u8{9, 8}},
			),
			.None,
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
			.None,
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
			testing.expect_value(t, e, .None)
			testing.expect(t, !p.authenticated)
			if mode == 2 {
				engine_server_handshake_abort(&o)
			} else if mode == 3 {
				engine_server_handshake_destroy(&o)
			} else {
				finished: [36]u8
				_, fe := finished_encode(finished[:], secret, transcript_snapshot(&transcript))
				assert(fe == .None)
				if mode == 1 {
					finished[35] ~= 1
				}
				_, _, he := engine_server_handshake_feed(&o, .Handshake, finished[:])
				testing.expect_value(t, he, .Finished_Failed if mode == 1 else .None)
				if mode != 1 {
					p, e = engine_server_handshake_parameters(&o)
					testing.expect_value(t, e, .None)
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
		ss, _ := credential_store.stats(store)
		testing.expect_value(t, ss.active_leases, 0)
	}
}

@(test)
server_parameters_allocation_faults_and_pending_event_cancel :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer credential_store.destroy(&store)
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
				{mode = .QUIC, alpn_protocols = []string{"h3"}, quic_transport_parameters = []u8{2}},
			),
			.None,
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
		ss, _ := credential_store.stats(store)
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
		e := engine_server_handshake_select_parameters(&o, id, {alpn_protocols = []string{"h3"}})
		// Selecting parameters accepts an existing event, without allocating a
		// new identity. Exhaustion is detected at the next producer event.
		testing.expect_value(t, e, .None if mode == 4 else .Allocation_Failed)
		if mode == 4 {
			engine_server_handshake_start_flight(&o, store, time.from_nanoseconds(1790000000 * 1000000000))
			event, _ := engine_server_handshake_peek(&o)
			testing.expect_value(t, event.kind, .None)
			testing.expect_value(t, o._error, .Identity_Exhausted)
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
			{mode = .QUIC, alpn_protocols = []string{string(name[:])}, quic_transport_parameters = local[:]},
		),
		.None,
	)
	testing.expect_value(t, server_parameters_extensions(&o), .None)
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
	testing.expect_value(t, engine_server_handshake_init(o, SERVER_HANDSHAKE_DEFAULT_CONFIG, owner_test_allocator(a)), .None)
	n, status, e := engine_server_handshake_feed(o, .Initial, wire)
	testing.expect_value(t, n, len(wire))
	testing.expect_value(t, status, .Need_Event_Drain)
	testing.expect_value(t, e, .None)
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
				testing.expect_value(t, e, .None)
				testing.expect_value(t, engine_server_handshake_start_flight(&o, nil, time.Time{}), .Invalid_State)
			}
			transcript_update(&reference, event.bytes)
			testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .None)
			testing.expect_value(t, transcript_snapshot(&o._transcript), transcript_snapshot(&reference))
			prefix := make([]u8, split)
			copy(prefix, ch2[:split])
			n, _, e := engine_server_handshake_feed(&o, .Initial, prefix)
			testing.expect_value(t, n, split)
			testing.expect_value(t, e, .None)
			for &b in prefix {b = 0xee}; delete(prefix)
			if split < len(ch2) {
				suffix := make([]u8, len(ch2) - split + 2)
				copy(suffix, ch2[split:])
				consumed, st, feed_error := engine_server_handshake_feed(&o, .Initial, suffix)
				testing.expect_value(t, consumed, len(ch2) - split)
				testing.expect_value(t, st, .Need_Event_Drain)
				testing.expect_value(t, feed_error, .None)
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
		testing.expect_value(t, e, .Malformed)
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
			testing.expect_value(t, e, .None)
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
				assert(n == len(ch1) - 1 && e == .None)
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
			testing.expect_value(t, fatal.error, .Allocation_Failed)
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
			testing.expect_value(t, e, .Limit)
		}
		if mode == 2 {
			o._next_id = max(u64)
			_, _, e := engine_server_handshake_feed(&o, .Initial, ch2)
			testing.expect_value(t, e, .Identity_Exhausted)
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
	testing.expect_value(t, e, .None)
	testing.expect_value(t, a.peak, 133120)
	testing.expect_value(t, a.calls, 3)
	fmt.printf("retry max first+second hello+scratch=%d bytes/%d grants; live after CH2=%d\n", a.peak, a.calls, a.live)
	engine_server_handshake_destroy(&o)
	owner_test_clean(t, &a)
	store := flight_test_store(t)
	defer credential_store.destroy(&store)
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
			testing.expect_value(t, feed_error, .None)
			peer, _ := engine_server_handshake_peek(&p)
			engine_server_handshake_accept(&p, peer.id)
			testing.expect_value(
				t,
				engine_server_handshake_start_flight(&p, store, time.from_nanoseconds(1790000000 * 1000000000)),
				.None,
			)
			fatal, _ := engine_server_handshake_peek(&p)
			testing.expect_value(t, fatal.kind, .Fatal)
			testing.expect_value(t, fatal.error, .Malformed)
		} else {
			testing.expect_value(t, feed_error, .Malformed)
		}
		engine_server_handshake_destroy(&p)
		owner_test_clean(t, &b)
		ss, _ := credential_store.stats(store)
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
			testing.expect_value(t, e, .Allocation_Failed)
		} else {
			store := flight_test_store(t)
			engine_server_handshake_feed(&o, .Initial, wire)
			peer, _ := engine_server_handshake_peek(&o)
			engine_server_handshake_accept(&o, peer.id)
			engine_server_handshake_start_flight(&o, store, time.from_nanoseconds(1790000000 * 1000000000))
			o._next_id = max(u64) - 1
			a.fail_at = 2
			engine_server_handshake_peek(&o)
			credential_store.destroy(&store)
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

flight_test_store :: proc(t: ^testing.T, large := false, repeat := 1) -> ^credential_store.Store {
	cert := #load("../../tests/testdata/credentials/rsa2048-valid.pem")
	key := #load("../../tests/testdata/credentials/rsa2048.pem")
	if large {
		cert = #load("../../tests/testdata/credentials/rsa4096-valid.pem")
		key = #load("../../tests/testdata/credentials/rsa4096.pem")
	}
	chain := make([]u8, len(cert) * repeat)
	defer delete(chain)
	for i in 0 ..< repeat {copy(chain[i * len(cert):], cert)}
	c, e := credentials.create(chain, key, {}, context.allocator)
	assert(e == .None)
	store, se := credential_store.create({}, context.allocator)
	assert(se.kind == .None)
	assert(credential_store.replace(store, &c).kind == .None)
	return store
}

flight_test_hello :: proc(dst: []u8, session: []u8 = nil, certificate_offer := true) -> ([]u8, [32]u8) {
	private: [32]u8
	for &b, i in private[:] {b = u8(i + 1)}
	public: [32]u8
	x25519.scalarmult_basepoint(public[:], private[:])
	share := hello_test_share()
	copy(share[6:], public[:])
	base := hello_test_extensions(share[:])
	signatures := [4]u8{0, 2, 4, 1}
	extensions: [6]Hello_Test_Extension
	copy(extensions[:], base[:])
	extensions[5] = {50, signatures[:]}
	return hello_test_wire(dst, extensions[:6 if certificate_offer else 5], session), private
}

flight_test_start :: proc(
	t: ^testing.T,
	o: ^Server_Handshake,
	a: ^Owner_Test_Audit,
	store: ^credential_store.Store,
	wire: []u8,
) {
	owner_test_ready(t, o, a, wire)
	testing.expect_value(
		t,
		engine_server_handshake_start_flight(o, store, time.from_nanoseconds(1790000000 * 1000000000)),
		.None,
	)
}

@(test)
server_flight_crypto_order_streaming_and_pin :: proc(t: ^testing.T) {
	for large in ([]bool{false, true}) {
		// Repeated DER intentionally exercises a chain cursor; ancestry/trust
		// verification belongs to credential publication policy, not this owner.
		store := flight_test_store(t, large, 3)
		defer credential_store.destroy(&store)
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
		testing.expect_value(t, server_flight_prepare_hello(&o, private, random), .None)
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
			testing.expect_value(t, e, .None)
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
					assert(he == .None)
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
			testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .None)
			testing.expect_value(t, transcript_snapshot(&o._transcript), transcript_snapshot(&reference))
			// Closing the store retires the generation, but every pending DER
			// chunk/signature still succeeds under the same live lease. The
			// lease is returned once the flight is done and Finished is awaited.
			if events == 0 {
				testing.expect_value(t, credential_store.close(store).kind, .None)
			}
			stats, _ := credential_store.stats(store)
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
		ss, _ := credential_store.stats(store)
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
					.None,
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
		ss, _ = credential_store.stats(store)
		testing.expect_value(t, ss.active_leases, 0)
		testing.expect_value(t, ss.generations, 0)
	}
}

@(test)
server_flight_admission_rejections :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer credential_store.destroy(&store)
	for mode in 0 ..< 5 {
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
		testing.expect(t, e == .Unsupported || e == .Credential_Failed)
		event, _ := engine_server_handshake_peek(&o)
		testing.expect_value(t, event.kind, .Fatal)
		stats, _ := credential_store.stats(store)
		testing.expect_value(t, stats.active_leases, 0)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
	for algorithm in x509.Signature_Algorithm {
		scheme := server_flight_certificate_scheme(algorithm)
		testing.expect_value(
			t,
			scheme != 0,
			algorithm == .RSA_SHA256 ||
			algorithm == .RSA_SHA384 ||
			algorithm == .RSA_SHA512 ||
			algorithm == .ECDSA_SHA256,
		)
	}
}

@(test)
server_flight_abort_each_event_and_allocation_failure :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer credential_store.destroy(&store)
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
			testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .None)
		}
		event, _ := engine_server_handshake_peek(&o)
		engine_server_handshake_abort(&o)
		testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .Invalid_Event)
		stats, _ := credential_store.stats(store)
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
		stats, _ := credential_store.stats(store)
		testing.expect_value(t, stats.active_leases, 0)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
	}
}

@(test)
server_flight_rejects_zero_share_and_signing_failure :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer credential_store.destroy(&store)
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
				assert(engine_server_handshake_accept(&o, event.id) == .None)
			}
			// Simulate a lost lease at the signing boundary (internal fault
			// injection only). It must terminate without bytes or success.
			assert(credential_store.release(store, &o._flight.lease).kind == .None)
		}
		event, _ := engine_server_handshake_peek(&o)
		testing.expect_value(t, event.kind, .Fatal)
		testing.expect_value(t, event.error, .Malformed if bad_share else .Signing_Failed)
		stats, _ := credential_store.stats(store)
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
	store: ^credential_store.Store,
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
		testing.expect_value(t, e, .None)
		if event.kind == .Handshake_Bytes {
			transcript_update(&transcript, event.bytes)
		}
		if event.kind == .Traffic_Secret && event.level == .Handshake && event.direction == .Read {
			copy(secret[:], event.secret)
		}
		testing.expect_value(t, engine_server_handshake_accept(o, event.id), .None)
	}
	testing.expect_value(t, o._phase, .Await_Client_Finished)
	testing.expect_value(t, transcript_snapshot(&o._transcript), transcript_snapshot(&transcript))
	n, e := finished_encode(wire[:], secret, transcript_snapshot(&transcript))
	testing.expect_value(t, n, 36)
	testing.expect_value(t, e, .None)
	return
}

finished_test_erased :: proc(
	t: ^testing.T,
	o: ^Server_Handshake,
	a: ^Owner_Test_Audit,
	store: ^credential_store.Store,
) {
	owner_test_clean(t, a)
	testing.expect(t, mem.check_zero_ptr(&o._flight, size_of(o._flight)))
	testing.expect(t, mem.check_zero_ptr(&o._transcript, size_of(o._transcript)))
	testing.expect(t, mem.check_zero(o._secret[:]) && mem.check_zero(o._header[:]))
	testing.expect(t, o._input == nil && o._output == nil && o._received == 0 && o._message_size == 0)
	stats, _ := engine_server_handshake_stats(o)
	testing.expect_value(t, stats.live_bytes, 0)
	ss, _ := credential_store.stats(store)
	testing.expect_value(t, ss.active_leases, 0)
}

@(test)
server_finished_every_split_and_single_completion :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer credential_store.destroy(&store)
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
				testing.expect_value(t, e, .None)
			}
			n, status, e := engine_server_handshake_feed(&o, .Handshake, wire[35:])
			testing.expect_value(t, n, 1)
			testing.expect_value(t, status, .Need_Event_Drain)
			testing.expect_value(t, e, .None)
		} else {
			prefix := wire
			n, status, e := engine_server_handshake_feed(&o, .Handshake, prefix[:split])
			testing.expect_value(t, n, split)
			testing.expect_value(t, e, .None)
			for &b in prefix[:] {b = 0xaa} 	// Feed retained no caller borrow.
			if split < 36 {
				testing.expect_value(t, status, .Need_Input)
				n, status, e = engine_server_handshake_feed(&o, .Handshake, wire[split:])
				testing.expect_value(t, n, 36 - split)
				testing.expect_value(t, e, .None)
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
		testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .None)
		testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .Invalid_Event)
		n, status, e := engine_server_handshake_feed(&o, .Handshake, nil)
		testing.expect_value(t, n, 0)
		testing.expect_value(t, status, .Terminal)
		testing.expect_value(t, e, .None)
		none, _ := engine_server_handshake_peek(&o)
		testing.expect_value(t, none.kind, .None)
		engine_server_handshake_destroy(&o)
		finished_test_erased(t, &o, &a, store)
	}
}

@(test)
server_finished_malformed_mac_transcript_suffix_and_exhaustion :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer credential_store.destroy(&store)
	for mode in 0 ..< 40 {
		a := Owner_Test_Audit {
			backing = context.allocator,
		}
		o: Server_Handshake
		wire := finished_test_start(t, &o, &a, store)
		input: [72]u8
		copy(input[:], wire[:])
		length := 36
		want := Server_Handshake_Error.Finished_Failed
		count := 36
		if mode < 36 {
			input[mode] ~= 1
			if mode < 4 {
				want = .Malformed
				count = 1 if mode == 0 else 4
			}
		} else if mode == 36 {
			transcript_update(&o._transcript, ([]u8){0}) // Correct MAC for a different transcript.
		} else if mode == 37 {
			copy(input[36:], wire[:])
			length = 72
			want = .Malformed
		} else if mode == 38 {
			input[36] = 0xff
			length = 37
			want = .Malformed
		} else {
			o._next_id = max(u64)
			want = .Identity_Exhausted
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
			testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .None)
		}
		engine_server_handshake_abort(&o)
		engine_server_handshake_destroy(&o)
		finished_test_erased(t, &o, &a, store)
	}
}

@(test)
server_finished_wrong_level_partial_cancel_and_pending_complete_teardown :: proc(t: ^testing.T) {
	store := flight_test_store(t)
	defer credential_store.destroy(&store)
	for stop in 0 ..= 36 {
		for mode in 0 ..< 4 {
			a := Owner_Test_Audit {
				backing = context.allocator,
			}
			o: Server_Handshake
			wire := finished_test_start(t, &o, &a, store)
			n, _, e := engine_server_handshake_feed(&o, .Handshake, wire[:stop])
			testing.expect_value(t, n, stop)
			testing.expect_value(t, e, .None)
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
		ss, _ := credential_store.stats(store)
		testing.expect_value(t, ss.active_leases, 0)
		// The signed flight no longer pins the generation: host retirement
		// frees it while the handshake awaits the client's Finished.
		testing.expect_value(t, credential_store.close(store).kind, .None)
		ss, _ = credential_store.stats(store)
		testing.expect_value(t, ss.generations, 0)
		if mode < 2 {
			if mode == 1 {
				wire[35] ~= 1
			}
			_, _, e := engine_server_handshake_feed(&o, .Handshake, wire[:])
			testing.expect_value(t, e, .None if mode == 0 else .Finished_Failed)
		} else if mode == 2 {
			engine_server_handshake_abort(&o)
		} else if mode == 3 {
			engine_server_handshake_destroy(&o)
		} else {
			_, _, e := engine_server_handshake_feed(&o, .Initial, wire[:])
			testing.expect_value(t, e, .Wrong_Level)
		}
		ss, _ = credential_store.stats(store)
		testing.expect_value(t, ss.active_leases, 0)
		testing.expect_value(t, ss.generations, 0)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
		ss, _ = credential_store.stats(store)
		testing.expect_value(t, ss.active_leases, 0)
		credential_store.destroy(&store)
	}
}

@(test)
server_handshake_returns_the_lease_before_client_finished :: proc(t: ^testing.T) {
	// A store admitting one lease: a client that never sends Finished must not
	// keep the next handshake from signing its flight.
	cert := #load("../../tests/testdata/credentials/rsa2048-valid.pem")
	key := #load("../../tests/testdata/credentials/rsa2048.pem")
	c, ce := credentials.create(cert, key, {}, context.allocator)
	assert(ce == .None)
	store, se := credential_store.create({max_leases = 1}, context.allocator)
	assert(se.kind == .None)
	assert(credential_store.replace(store, &c).kind == .None)
	a1 := Owner_Test_Audit {
		backing = context.allocator,
	}
	o1: Server_Handshake
	_ = finished_test_start(t, &o1, &a1, store)
	testing.expect_value(t, o1._phase, .Await_Client_Finished)
	ss, _ := credential_store.stats(store)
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
		.None,
	)
	ss, _ = credential_store.stats(store)
	testing.expect_value(t, ss.active_leases, 1)

	engine_server_handshake_destroy(&o2)
	owner_test_clean(t, &a2)
	engine_server_handshake_destroy(&o1)
	owner_test_clean(t, &a1)
	ss, _ = credential_store.stats(store)
	testing.expect_value(t, ss.active_leases, 0)
	credential_store.destroy(&store)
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

// Drives a real full handshake through ticket issuance; no synthetic success or
// caller-installed PSK can manufacture the ticket used in the next handshake.
@(private)
ticket_test_issue :: proc(t: ^testing.T, identity: ^credential_store.Store, config: Server_Handshake_Config) -> Session {
	owner: Server_Handshake
	assert(engine_server_handshake_init(&owner, config, context.allocator) == .None)
	defer engine_server_handshake_destroy(&owner)
	wire: [1024]u8
	hello, _ := flight_test_hello(wire[:])
	_, _, e := engine_server_handshake_feed(&owner, .Initial, hello)
	assert(e == .None)
	event, _ := engine_server_handshake_peek(&owner)
	assert(engine_server_handshake_accept(&owner, event.id) == .None)
	assert(engine_server_handshake_start_flight(&owner, identity, time.now()) == .None)
	for _ in 0 ..< 100 {
		event, _ = engine_server_handshake_peek(&owner)
		if event.kind == .None {
			break
		}
		assert(event.kind != .Fatal)
		assert(engine_server_handshake_accept(&owner, event.id) == .None)
	}
	master := owner._resumption.master
	defer crypto.zero_explicit(&master, size_of(master))
	finished: [36]u8
	_, fe := finished_encode(finished[:], server_test_client_secret(&owner), transcript_snapshot(&owner._transcript))
	assert(fe == .None)
	transcript := owner._transcript
	transcript_update(&transcript, finished[:])
	hash := transcript_snapshot(&transcript)
	secret: [32]u8
	schedule_expand(.SHA256, master[:], "res master", hash[:], secret[:])
	defer crypto.zero_explicit(&secret, size_of(secret))
	_, _, e = engine_server_handshake_feed(&owner, .Handshake, finished[:])
	assert(e == .None)
	event, _ = engine_server_handshake_peek(&owner)
	testing.expect_value(t, event.kind, .Handshake_Bytes)
	testing.expect_value(t, event.level, .Application)
	session: Session
	assert(session_remember(&session, secret, event.bytes, "localhost", time.now()))
	testing.expect(t, !server_handshake_resumed(&owner))
	assert(engine_server_handshake_accept(&owner, event.id) == .None)
	event, _ = engine_server_handshake_peek(&owner)
	testing.expect_value(t, event.kind, .Complete)
	assert(engine_server_handshake_accept(&owner, event.id) == .None)
	testing.expect_value(t, owner._stats.live_bytes, 0)
	return session
}

@(test)
server_tickets_binder_context_and_fallback :: proc(t: ^testing.T) {
	identity := mtls_store(t, #load("../../tests/testdata/mtls/server.pem"), #load("../../tests/testdata/mtls/server-key.pem"))
	defer credential_store.destroy(&identity)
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
		assert(engine_server_handshake_init(&owner, config, context.allocator) == .None)
		_, _, e := engine_server_handshake_feed(&owner, .Initial, wire[:n])
		assert(e == .None)
		event, _ := engine_server_handshake_peek(&owner)
		assert(engine_server_handshake_accept(&owner, event.id) == .None)
		if mode == 5 {
			assert(server_parameters_select(&owner, {}) == .None)
			owner._parameters.value.alpn = transmute([]u8)string("h2")
		}
		if mode == 7 {
			owner._hello.server_name = transmute([]u8)string("other.example")
		}
		if mode == 8 {
			replacement, ce := credentials.create(
				#load("../../tests/testdata/mtls/server.pem"),
				#load("../../tests/testdata/mtls/server-key.pem"),
				{},
				context.allocator,
			); assert(ce == .None); assert(credential_store.replace(identity, &replacement).kind == .None)
		}
		roots: Root_Pool
		defer root_pool_destroy(&roots)
		policy: Client_Auth_Config
		if mode == 9 {
			assert(engine_root_pool_parse(&roots, #load("../../tests/testdata/mtls/root.pem")).kind == .None)
			policy = {
				mode  = .Require,
				roots = roots.roots[:roots.count],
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
		} else {
			testing.expect_value(t, e, .None)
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
		store: ^credential_store.Store
		if mode == 1 {
			store = flight_test_store(t)
		} else {
			c, e := credentials.create(
				#load("../../tests/testdata/credentials/p256-valid.pem"),
				#load("../../tests/testdata/credentials/p256.pem"),
				{},
				context.allocator,
			); assert(e == .None)
			var_error: credential_store.Error
			store, var_error = credential_store.create({}, context.allocator)
			assert(var_error.kind == .None)
			assert(credential_store.replace(store, &c).kind == .None)
		}
		defer credential_store.destroy(&store)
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
		if mode != 0 {
			testing.expect_value(t, e, .Unsupported)
		} else {
			testing.expect_value(t, e, .None)
			saw_verify := false
			for _ in 0 ..< 100 {
				event, ee := engine_server_handshake_peek(&o)
				testing.expect_value(t, ee, .None)
				if event.kind == .None {
					break
				}
				testing.expect(t, event.kind != .Fatal)
				if event.kind == .Handshake_Bytes && len(event.bytes) > 8 && event.bytes[0] == 15 {
					saw_verify = true
					testing.expect_value(t, hello_u16(event.bytes, 4), u16(0x0403))
					testing.expect(t, len(event.bytes) >= 16 && len(event.bytes) <= 80)
				}
				testing.expect_value(t, engine_server_handshake_accept(&o, event.id), .None)
			}
			testing.expect(t, saw_verify)
			testing.expect_value(t, o._phase, .Await_Client_Finished)
			snap, _ := credential_store.stats(store)
			testing.expect_value(t, snap.active_leases, 0)
		}
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
		snap, _ := credential_store.stats(store)
		testing.expect_value(t, snap.active_leases, 0)
	}
}

@(test)
server_pss_sha256_certificate_chain_admission :: proc(t: ^testing.T) {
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
		credential, ce := credentials.create(chain, key, {}, context.allocator)
		testing.expect_value(t, ce, .None)
		assert(credential != nil)
		defer credentials.destroy(&credential)
		metadata, me := credentials.certificate_algorithms(credential, 0)
		testing.expect_value(t, me, .None)
		testing.expect_value(t, metadata.signature, .RSA_PSS)
		store, se := credential_store.create({}, context.allocator)
		assert(se.kind == .None)
		defer credential_store.destroy(&store)
		assert(credential_store.replace(store, &credential).kind == .None)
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
		good := mode == 0 || mode == 1 || mode == 7
		testing.expect_value(t, e, .None if good else .Unsupported)
		before, _ := credential_store.stats(store)
		testing.expect_value(t, before.active_leases, 1 if good else 0)
		engine_server_handshake_destroy(&o)
		owner_test_clean(t, &a)
		after, _ := credential_store.stats(store)
		testing.expect_value(t, after.active_leases, 0)
	}
}

@(test)
server_flight_signing_cost :: proc(t: ^testing.T) {
	for large in ([]bool{false, true}) {
		store := flight_test_store(t, large)
		lease, e := credential_store.acquire(store)
		assert(e.kind == .None)
		before, after: posix.rusage
		assert(posix.getrusage(.SELF, &before) == {})
		started := time.tick_now()
		for _ in 0 ..< 3 {
			output: [512]u8
			digest: [32]u8
			digest[0] = 153
			prior := context.allocator
			context.allocator = mem.panic_allocator()
			n, se := credential_store.sign_digest_pss_sha256(store, lease, digest, output[:])
			context.allocator = prior
			testing.expect(t, se.kind == .None && n == (512 if large else 256))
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
		assert(credential_store.release(store, &lease).kind == .None)
		assert(credential_store.destroy(&store).kind == .None)
	}
}
