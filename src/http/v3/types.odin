package http3

import "shared:async/quic"
import "core:mem"
import "core:net"

// Sans-I/O HTTP/3 framing and QPACK codec (frame.odin, qpack.odin). Callers own
// every buffer; the codec opens no socket and waits on no peer. A blocked field
// section returns immediately; independent peers block only inside QUIC.

// What this codec refuses or reports by itself: a bad argument, a buffer too
// small, a bound of its own, input that is not complete yet.
HTTP3_Error :: enum u8 {
	None,
	Need_Input,
	Invalid_Config,
	Invalid_Input,
	Destination_Undersized,
	Overlapping_Buffers,
	Limit_Exceeded,
	Integer_Overflow,
	Invalid_Huffman,
	// Required Insert Count is not in the dynamic table yet. The decoder does
	// not wait. Retry only after encoder-stream input or cancel the stream.
	Blocked,
}

Error_Code :: enum u64 {
	None                       = 0,
	H3_No_Error                = 0x0100,
	H3_General_Protocol_Error  = 0x0101,
	H3_Internal_Error          = 0x0102,
	H3_Stream_Creation_Error   = 0x0103,
	H3_Closed_Critical_Stream  = 0x0104,
	H3_Frame_Unexpected        = 0x0105,
	H3_Frame_Error             = 0x0106,
	H3_Excessive_Load          = 0x0107,
	H3_Id_Error                = 0x0108,
	H3_Settings_Error          = 0x0109,
	H3_Missing_Settings        = 0x010a,
	H3_Request_Rejected        = 0x010b,
	H3_Request_Cancelled       = 0x010c,
	H3_Request_Incomplete      = 0x010d,
	H3_Message_Error           = 0x010e,
	H3_Connect_Error           = 0x010f,
	H3_Version_Fallback        = 0x0110,
	Qpack_Decompression_Failed = 0x0200,
	Qpack_Encoder_Stream_Error = 0x0201,
	Qpack_Decoder_Stream_Error = 0x0202,
}

// Whom an error ends. It travels beside the Error, never inside it: as the
// last result of the procedure that judged the peer's input.
//   None: nothing is sent; the Error is the caller's own.
//   Stream: the stream is reset; the connection goes on.
//   Connection: the connection closes.
Error_Scope :: enum u8 {
	None,
	Stream,
	Connection,
}

// Every failure of the codec. The variant says where it came from:
//   HTTP3_Error: the codec's own checks.
//   Error_Code: the peer broke RFC 9114 or RFC 9204, with the code the rules
//     give it. The Error_Scope beside the Error says whether it ends the
//     stream or the connection.
// A HTTP3_Error.Limit_Exceeded whose scope is Stream or Connection is a
// bound of this endpoint that the peer's input passed: error_code gives the
// H3_EXCESSIVE_LOAD that tells the peer so.
Error :: union #shared_nil {
	HTTP3_Error,
	Error_Code,
}

// The application error code that tells the peer about error: its own code
// when the peer broke the protocol, H3_EXCESSIVE_LOAD when the peer's input
// passed a bound of this endpoint, None when the error is local.
error_code :: proc(error: Error, scope: Error_Scope) -> Error_Code {
	if code, violation := error.(Error_Code); violation {
		return code
	}

	if error == .Limit_Exceeded && scope != .None {
		return .H3_Excessive_Load
	}

	return .None
}

// Absolute local ceilings. Zero is never rewritten into a default.
MAX_FRAME_PAYLOAD :: u64(1 << 24)
MAX_FIELD_SECTION :: u64(1 << 20)
MAX_STRING_BYTES :: u32(1 << 20)
MAX_ENCODED_BLOCK_BYTES :: u32(1 << 20)
MAX_FIELDS :: int(4096)
MAX_TABLE_CAPACITY :: u32(1 << 20)
MAX_BLOCKED_STREAMS :: int(1024)
MAX_SETTINGS :: int(64)
// The interim (1xx) heads one message's receiver skips before the final head
// when nothing else is configured (Stream.max_informational,
// Client_Request.max_informational): sixteen interim heads pass, a
// seventeenth fails the message.
MAX_INFORMATIONAL :: int(16)
MAX_INTEGER_OCTETS :: u8(16)
// Also the bound of QPACK prefixed integers (RFC 9204 section 4.1.1).
MAX_VARINT :: u64((u64(1) << 62) - 1)

Limits :: struct {
	max_frame_payload:       u64,
	max_field_section_size:  u64,
	max_string_bytes:        u32,
	max_encoded_block_bytes: u32,
	max_fields:              int,
	max_table_capacity:      u32,
	max_blocked_streams:     int,
	max_integer_octets:      u8,
}

// Local admission defaults, not the peer's RFC defaults. Peer QPACK capacity
// and blocked-stream count stay zero until SETTINGS says otherwise.
DEFAULT_LIMITS :: Limits {
	max_frame_payload       = 64 * 1024,
	max_field_section_size  = 64 * 1024,
	max_string_bytes        = 16 * 1024,
	max_encoded_block_bytes = 64 * 1024,
	max_fields              = 128,
	max_table_capacity      = 4096,
	max_blocked_streams     = 16,
	max_integer_octets      = MAX_INTEGER_OCTETS,
}

limits_validate :: proc(limits: Limits) -> Error {
	if limits.max_frame_payload == 0 { return .Invalid_Config }
	if limits.max_frame_payload > MAX_FRAME_PAYLOAD { return .Invalid_Config }
	if limits.max_field_section_size == 0 { return .Invalid_Config }
	if limits.max_field_section_size > MAX_FIELD_SECTION { return .Invalid_Config }
	if limits.max_string_bytes == 0 { return .Invalid_Config }
	if limits.max_string_bytes > MAX_STRING_BYTES { return .Invalid_Config }
	if limits.max_encoded_block_bytes == 0 { return .Invalid_Config }
	if limits.max_encoded_block_bytes > MAX_ENCODED_BLOCK_BYTES { return .Invalid_Config }
	if limits.max_fields < 1 { return .Invalid_Config }
	if limits.max_fields > MAX_FIELDS { return .Invalid_Config }
	if limits.max_table_capacity > MAX_TABLE_CAPACITY { return .Invalid_Config }
	if limits.max_blocked_streams < 0 { return .Invalid_Config }
	if limits.max_blocked_streams > MAX_BLOCKED_STREAMS { return .Invalid_Config }
	if limits.max_integer_octets < 1 { return .Invalid_Config }
	if limits.max_integer_octets > MAX_INTEGER_OCTETS { return .Invalid_Config }

	return {}
}

Field :: struct {
	name, value:   string,
	never_indexed: bool,
}

Role :: enum u8 {
	Client,
	Server,
}

Section_Kind :: enum u8 {
	Request,
	Response,
	Trailer,
}

// RFC 9114 section 7.2 frame type identifiers. Unknown values stay raw u64s.
FRAME_DATA :: u64(0x00)
FRAME_HEADERS :: u64(0x01)
FRAME_CANCEL_PUSH :: u64(0x03)
FRAME_SETTINGS :: u64(0x04)
FRAME_PUSH_PROMISE :: u64(0x05)
FRAME_GOAWAY :: u64(0x07)
FRAME_MAX_PUSH_ID :: u64(0x0d)

// RFC 9114 section 6.2 unidirectional stream types.
STREAM_CONTROL :: u64(0x00)
STREAM_PUSH :: u64(0x01)
STREAM_ENCODER :: u64(0x02)
STREAM_DECODER :: u64(0x03)

// RFC 9114 section 7.2.4 and RFC 9204 section 5.
SETTING_QPACK_MAX_TABLE_CAPACITY :: u64(0x01)
SETTING_MAX_FIELD_SECTION_SIZE :: u64(0x06)
SETTING_QPACK_BLOCKED_STREAMS :: u64(0x07)
SETTING_ENABLE_CONNECT_PROTOCOL :: u64(0x08)

Setting :: struct {
	id, value: u64,
}

// Known settings only. Nil max_field_section means the RFC unlimited default.
// Zero QPACK capacity and zero blocked streams are the RFC defaults.
Peer_Settings :: struct {
	enable_connect_protocol: bool,
	max_field_section:       Maybe(u64),
	qpack_max_table:         u64,
	qpack_blocked_streams:   u32,
}

connection_error :: proc(code: Error_Code) -> (Error, Error_Scope) {
	return code, .Connection
}

stream_error :: proc(code: Error_Code) -> (Error, Error_Scope) {
	return code, .Stream
}

frame_reserved :: proc(type: u64) -> bool {
	return type == 0x02 || type == 0x06 || type == 0x08 || type == 0x09
}

setting_reserved :: proc(id: u64) -> bool {
	return id == 0x02 || id == 0x03 || id == 0x04 || id == 0x05
}

client_stream_budget :: proc(c: ^Client) -> bool {
	if c == nil || !c.adopted {
		return c != nil && !c.dead
	}

	// Leave room for bounded peer/control bookkeeping before native metadata fills.
	return quic.remaining_stream_records(&c.transport) > 2 && quic.stream_admission(&c.transport, c.next_bidi) == .None
}

pool_allocator :: proc(p: ^Pool) -> mem.Allocator {
	if p.have_allocator {
		return p.allocator
	}

	return context.allocator
}

pool_has_retiring_lane :: proc(p: ^Pool) -> bool {
	for slot in p.slots {
		if slot.client != nil &&
		   slot.holds == 0 &&
		   !client_has_tunnels(slot.client) &&
		   slot.client.shutdown.local_draining &&
		   !client_retire_ready(slot.client) {
			return true
		}
	}

	return false
}

// Pool and allocator must outlive all admitted lanes and their pinned tunnels.
pool_init :: proc(p: ^Pool, config: Pool_Config = {}, allocator := context.allocator) -> Client_Error {
	if p == nil { return .Invalid_Request }
	if p.have_allocator { return .Invalid_Request }
	if config.max_lanes < 0 { return .Invalid_Request }
	if config.max_lanes > POOL_CAP { return .Invalid_Request }
	if !idle_config_valid(config.idle) { return .Invalid_Request }
	if !receive_buffer_valid(config.receive_buffer_bytes) { return .Invalid_Request }
	if allocator.procedure == nil { return .Invalid_Request }
	if .Free not_in mem.query_features(allocator) { return .Invalid_Request }

	for slot in p.slots {
		if slot.used || slot.client != nil {
			return .Invalid_Request
		}
	}

	p.config = config
	p.allocator = allocator
	p.have_allocator = true

	return .None
}

// Unknown versions use only invariant fields. No TLS/peer state is allocated,
// and a response is smaller than the admitted 1200-byte request datagram.
version_negotiation_reply :: proc(socket: net.UDP_Socket, peer: net.Endpoint, datagram: []u8) -> bool {
	inv, e := quic.invariant_decode(datagram)

	if e != .None || !inv.long_header || inv.version == 0 || inv.version == 1 || len(datagram) < 1200 {
		return false
	}

	packet: [7 + 255 + 255 + 4]u8
	n, error := quic.version_negotiation_encode(packet[:], inv.source_id, inv.destination_id, []u32{ 1 })

	if error != .None {
		return false
	}

	written, se := net.send_udp(socket, packet[:n], peer)

	return se == nil && written == n
}

client_receive_version_negotiation :: proc(c: ^Client, view: quic.Packet_View) -> bool {
	// A processed Retry or authenticated packet fixes the current attempt. VN
	// never changes its keys, CIDs, version or request delivery state afterward.
	if c.retry.accepted { return true }
	if c.accepted { return true }
	if c.authed { return true }
	if c.adopted { return true }
	if c.hs.have_largest[0] { return true }
	if c.hs.have_largest[1] { return true }
	if c.hs.have_largest[2] { return true }

	if string(view.invariant.destination_id) != string(c.scid[:c.scid_len]) { return true }
	if string(view.invariant.source_id) != string(c.odcid[:c.odcid_len]) { return true }

	for i in 0 ..< len(view.versions) / 4 {
		v, ok := quic.version_at(view, i)

		if !ok || v == 1 {
			return true
		}
	}

	// This transport implements v1. A matching, admissible VN cannot select a
	// second supported version, so terminate with an explicit negotiation reason.
	return client_fail(c, .Protocol, "version negotiation")
}
