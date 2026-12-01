package http3

import "base:runtime"
import "core:mem"
import "core:net"
import "core:testing"
import "shared:async/quic"

// Every limit is checked against its own floor and ceiling; zero is never
// read as a default.
@(test)
limits_validate_checks_each_bound :: proc(t: ^testing.T) {
	testing.expect_value(t, limits_validate(DEFAULT_LIMITS), nil)

	widest := Limits {
		max_frame_payload       = MAX_FRAME_PAYLOAD,
		max_field_section_size  = MAX_FIELD_SECTION,
		max_string_bytes        = MAX_STRING_BYTES,
		max_encoded_block_bytes = MAX_ENCODED_BLOCK_BYTES,
		max_fields              = MAX_FIELDS,
		max_table_capacity      = MAX_TABLE_CAPACITY,
		max_blocked_streams     = MAX_BLOCKED_STREAMS,
		max_integer_octets      = MAX_INTEGER_OCTETS,
	}
	testing.expect_value(t, limits_validate(widest), nil)

	// No dynamic table and no blocked streams are valid local choices.
	narrowest := DEFAULT_LIMITS
	narrowest.max_table_capacity = 0
	narrowest.max_blocked_streams = 0
	narrowest.max_fields = 1
	narrowest.max_integer_octets = 1
	testing.expect_value(t, limits_validate(narrowest), nil)

	for case_ in 0 ..< 15 {
		limits := DEFAULT_LIMITS

		switch case_ {
		case 0:
			limits.max_frame_payload = 0
		case 1:
			limits.max_frame_payload = MAX_FRAME_PAYLOAD + 1
		case 2:
			limits.max_field_section_size = 0
		case 3:
			limits.max_field_section_size = MAX_FIELD_SECTION + 1
		case 4:
			limits.max_string_bytes = 0
		case 5:
			limits.max_string_bytes = MAX_STRING_BYTES + 1
		case 6:
			limits.max_encoded_block_bytes = 0
		case 7:
			limits.max_encoded_block_bytes = MAX_ENCODED_BLOCK_BYTES + 1
		case 8:
			limits.max_fields = 0
		case 9:
			limits.max_fields = MAX_FIELDS + 1
		case 10:
			limits.max_table_capacity = MAX_TABLE_CAPACITY + 1
		case 11:
			limits.max_blocked_streams = -1
		case 12:
			limits.max_blocked_streams = MAX_BLOCKED_STREAMS + 1
		case 13:
			limits.max_integer_octets = 0
		case 14:
			limits.max_integer_octets = MAX_INTEGER_OCTETS + 1
		}

		error := limits_validate(limits)
		testing.expectf(t, error == .Invalid_Config, "case %d: %v", case_, error)
		testing.expectf(t, error_code(error, .None) == .None, "case %d: %v", case_, error)
	}
}

@(test)
error_constructors_set_kind_scope_and_code :: proc(t: ^testing.T) {
	connection, connection_scope := connection_error(.H3_Frame_Unexpected)
	testing.expect_value(t, connection, Error_Code.H3_Frame_Unexpected)
	testing.expect_value(t, connection_scope, Error_Scope.Connection)
	testing.expect_value(t, error_code(connection, connection_scope), Error_Code.H3_Frame_Unexpected)
	stream, stream_scope := stream_error(.H3_Message_Error)
	testing.expect_value(t, stream, Error_Code.H3_Message_Error)
	testing.expect_value(t, stream_scope, Error_Scope.Stream)
	testing.expect_value(t, error_code(stream, stream_scope), Error_Code.H3_Message_Error)
}

// The HTTP/2 frame types and settings RFC 9114 sections 7.2.8 and 7.2.4.1
// reserve; the HTTP/3 ones of the same number are not among them.
@(test)
reserved_frame_types_and_settings_are_the_http2_ones :: proc(t: ^testing.T) {
	for type in ([]u64{0x02, 0x06, 0x08, 0x09}) {
		testing.expectf(t, frame_reserved(type), "frame %x", type)
	}

	for type in ([]u64{FRAME_DATA, FRAME_HEADERS, FRAME_CANCEL_PUSH, FRAME_SETTINGS, FRAME_PUSH_PROMISE, FRAME_GOAWAY, FRAME_MAX_PUSH_ID, 0x0a, 0x21}) {
		testing.expectf(t, !frame_reserved(type), "frame %x", type)
	}

	for id in ([]u64{0x02, 0x03, 0x04, 0x05}) {
		testing.expectf(t, setting_reserved(id), "setting %x", id)
	}

	for id in ([]u64{0x00, SETTING_QPACK_MAX_TABLE_CAPACITY, SETTING_MAX_FIELD_SECTION_SIZE, SETTING_QPACK_BLOCKED_STREAMS, SETTING_ENABLE_CONNECT_PROTOCOL, 0x21}) {
		testing.expectf(t, !setting_reserved(id), "setting %x", id)
	}
}

// Before adoption only a dead client has no budget; no client has none.
@(test)
client_stream_budget_before_adoption :: proc(t: ^testing.T) {
	testing.expect(t, !client_stream_budget(nil))
	c := new(Client)
	defer free(c)
	testing.expect(t, client_stream_budget(c))
	c.dead = true
	testing.expect(t, !client_stream_budget(c))
}

@(test)
pool_allocator_is_the_pool_s_once_set :: proc(t: ^testing.T) {
	p := new(Pool)
	defer free(p)
	testing.expect(t, pool_allocator(p).procedure == context.allocator.procedure)

	arena: mem.Arena
	backing: [64]u8
	mem.arena_init(&arena, backing[:])
	p.allocator = mem.arena_allocator(&arena)
	testing.expect(t, pool_allocator(p).procedure == context.allocator.procedure)
	p.have_allocator = true
	testing.expect(t, pool_allocator(p).data == rawptr(&arena))
}

// A pool is initialized once, with a bounded lane count, valid idle and
// receive-buffer settings, and an allocator that can free; a refused call
// leaves it untouched.
@(test)
pool_init_admits_only_valid_configurations :: proc(t: ^testing.T) {
	testing.expect_value(t, pool_init(nil), Client_Error.Invalid_Request)

	arena: mem.Arena
	backing: [64]u8
	mem.arena_init(&arena, backing[:])
	refused := []struct {
		config:    Pool_Config,
		allocator: runtime.Allocator,
	} {
		{{max_lanes = -1}, context.allocator},
		{{max_lanes = POOL_CAP + 1}, context.allocator},
		{{idle = {timeout = -1}}, context.allocator},
		{{idle = {disable = true, timeout = 1}}, context.allocator},
		{{receive_buffer_bytes = -2}, context.allocator},
		{{}, {}},
		// An arena cannot free a lane on its own.
		{{}, mem.arena_allocator(&arena)},
	}

	for item, i in refused {
		p := new(Pool)
		testing.expectf(t, pool_init(p, item.config, item.allocator) == .Invalid_Request, "case %d", i)
		testing.expectf(t, !p.have_allocator && p.config == {}, "case %d", i)
		free(p)
	}

	p := new(Pool)
	defer free(p)
	p.slots[3].used = true
	testing.expect_value(t, pool_init(p), Client_Error.Invalid_Request)
	p.slots[3].used = false
	c := new(Client)
	defer free(c)
	p.slots[5].client = c
	testing.expect_value(t, pool_init(p), Client_Error.Invalid_Request)
	p.slots[5].client = nil

	config := Pool_Config {
		max_lanes   = POOL_CAP,
		nonblocking = true,
	}
	testing.expect_value(t, pool_init(p, config), Client_Error.None)
	testing.expect(t, p.have_allocator && p.config == config)
	testing.expect(t, p.allocator.procedure == context.allocator.procedure)
	// Once only.
	testing.expect_value(t, pool_init(p), Client_Error.Invalid_Request)
	testing.expect(t, p.config == config)
}

// A lane retires while it is draining, held by nobody, carries no tunnel and
// has not closed yet.
@(test)
pool_has_retiring_lane_needs_a_free_draining_lane :: proc(t: ^testing.T) {
	p := new(Pool)
	defer free(p)
	testing.expect(t, !pool_has_retiring_lane(p))

	c := new(Client)
	defer free(c)
	p.slots[2].client = c
	testing.expect(t, !pool_has_retiring_lane(p))
	c.shutdown.local_draining = true
	testing.expect(t, pool_has_retiring_lane(p))

	p.slots[2].holds = 1
	testing.expect(t, !pool_has_retiring_lane(p))
	p.slots[2].holds = 0

	tunnel: Client_Connect
	c.tunnels[0] = &tunnel
	testing.expect(t, !pool_has_retiring_lane(p))
	c.tunnels[0] = nil

	// A dead lane has retired already.
	c.dead = true
	testing.expect(t, !pool_has_retiring_lane(p))
}

@(private = "file")
vn_test_datagram :: proc(buffer: []u8, version: u32, size: int) -> []u8 {
	// A long header: form bit, then the version, the destination and the
	// source connection IDs (RFC 8999 section 5.1), padded to size.
	buffer[0] = 0xc0
	buffer[1] = u8(version >> 24)
	buffer[2] = u8(version >> 16)
	buffer[3] = u8(version >> 8)
	buffer[4] = u8(version)
	buffer[5] = 8
	copy(buffer[6:], "destinat")
	buffer[14] = 8
	copy(buffer[15:], "sourceid")

	return buffer[:size]
}

// Only an unknown version in a long-header datagram of at least 1200 bytes
// earns a reply; the refusals come before the socket is touched.
@(test)
version_negotiation_reply_refuses_what_needs_no_answer :: proc(t: ^testing.T) {
	buffer: [1500]u8
	unused := net.UDP_Socket(-1)
	peer := net.Endpoint{net.IP4_Loopback, 4433}

	testing.expect(t, !version_negotiation_reply(unused, peer, vn_test_datagram(buffer[:], 1, 1200)))
	testing.expect(t, !version_negotiation_reply(unused, peer, vn_test_datagram(buffer[:], 0, 1200)))
	testing.expect(t, !version_negotiation_reply(unused, peer, vn_test_datagram(buffer[:], 0x1a2a3a4a, 1199)))
	testing.expect(t, !version_negotiation_reply(unused, peer, buffer[:4]))

	short := vn_test_datagram(buffer[:], 0x1a2a3a4a, 1200)
	short[0] = 0x40
	testing.expect(t, !version_negotiation_reply(unused, peer, short))

	// An admissible datagram whose reply the socket refuses is no reply.
	testing.expect(t, !version_negotiation_reply(unused, peer, vn_test_datagram(buffer[:], 0x1a2a3a4a, 1200)))
}

@(private = "file")
vn_test_view :: proc(packet: []u8, destination, source: []u8, versions: []u32) -> quic.Packet_View {
	n, e := quic.version_negotiation_encode(packet, destination, source, versions, 0)
	assert(e == .None)
	view, _, de := quic.packet_decode_v1(packet[:n])
	assert(de == .None && view.kind == .Version_Negotiation)

	return view
}

// A Version Negotiation packet ends the attempt only while nothing fixed it,
// when it echoes this attempt's connection IDs and when it leaves out v1
// (RFC 9000 section 6.2); otherwise it is ignored.
@(test)
client_receive_version_negotiation_ignores_all_but_an_admissible_list :: proc(t: ^testing.T) {
	c := new(Client)
	defer free(c)
	c.scid_len = copy(c.scid[:], "clientid")
	c.odcid_len = copy(c.odcid[:], "original")
	packet: [128]u8
	unknown := []u32{0x7a7a7a7a, 0x0a1a2a3a}
	own_destination := c.scid[:c.scid_len]
	own_source := c.odcid[:c.odcid_len]

	for scenario in 0 ..< 8 {
		c^ = {}
		c.scid_len = copy(c.scid[:], "clientid")
		c.odcid_len = copy(c.odcid[:], "original")
		destination, source, versions := own_destination, own_source, unknown

		switch scenario {
		case 0:
			c.retry.accepted = true
		case 1:
			c.accepted = true
		case 2:
			c.authed = true
		case 3:
			c.adopted = true
		case 4:
			c.hs.have_largest[2] = true
		case 5:
			destination = []u8{9, 9, 9}
		case 6:
			source = []u8{8, 8}
		case 7:
			versions = []u32{0x7a7a7a7a, 1}
		}

		view := vn_test_view(packet[:], destination, source, versions)
		testing.expectf(t, client_receive_version_negotiation(c, view), "scenario %d", scenario)
		testing.expectf(t, !c.dead && c.err == .None, "scenario %d", scenario)
	}

	c^ = {}
	c.scid_len = copy(c.scid[:], "clientid")
	c.odcid_len = copy(c.odcid[:], "original")
	view := vn_test_view(packet[:], c.scid[:c.scid_len], c.odcid[:c.odcid_len], unknown)
	testing.expect(t, !client_receive_version_negotiation(c, view))
	testing.expect(t, c.dead)
	testing.expect_value(t, c.err, Client_Error.Protocol)
	testing.expect_value(t, string(c.reason_buf[:c.reason_len]), "version negotiation")
}

// The Error of a call that returns its Error_Scope after it, for an assertion
// about the Error alone.
test_error :: proc(error: Error, _: Error_Scope) -> Error {
	return error
}
