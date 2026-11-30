package http2

import "core:mem"
import "core:testing"
import "shared:async/http/hpack"

// Protocol initial values come from RFC9113 5.2/6.5.2, independently of local
// finite admission. This gate tests actual pure normalization/validation only.
@(test)
h2_api_contract :: proc(t: ^testing.T) {
	context.allocator = mem.panic_allocator()
	context.temp_allocator = mem.panic_allocator()
	testing.expect_value(t, len(CLIENT_PREFACE), 24)
	testing.expect_value(t, FRAME_HEADER_SIZE, 9)

	for role in ([2]Role{.Client, .Server}) {
		peer, e := initial_peer_settings(role)
		testing.expect_value(t, e.kind, .None)
		testing.expect_value(t, peer.header_table_size, u32(4096))
		testing.expect_value(t, peer.initial_window_size, u32(65535))
		testing.expect_value(t, peer.max_frame_size, u32(16384))
		testing.expect_value(t, peer.enable_push, role == .Client)
		_, concurrency_present := peer.max_concurrent_streams.?
		_, headers_present := peer.max_header_list_size.?
		testing.expect(t, !concurrency_present && !headers_present)
		resolved, ce := config_resolve({role = role})
		testing.expect_value(t, ce.kind, .None)
		testing.expect_value(t, resolved.limits.streams, 128)
		testing.expect_value(t, resolved.initial_stream_capacity, 16)
	}

	_, bad_role := initial_peer_settings(Role(255))
	testing.expect_value(t, bad_role.kind, .Invalid_Config)
	_, bad_config_role := config_resolve({role = Role(255)})
	testing.expect_value(t, bad_config_role.kind, .Invalid_Config)
	// Admission0 remains0 even if metadata capacity is much larger.
	zero := DEFAULT_LIMITS
	zero.streams, zero.reserved_streams, zero.header_fields = 0, 0, 0
	zero.header_block_bytes, zero.header_list_bytes, zero.hpack_table_bytes = 0, 0, 0
	zero.retained_body_bytes, zero.body_chunks, zero.pending_pings = 0, 0, 0
	config, ce := config_resolve({limits = zero, initial_stream_capacity = 1024})
	testing.expect_value(t, ce.kind, .None)
	testing.expect_value(t, config.limits, zero)
	testing.expect_value(t, config.initial_stream_capacity, 1024)
	config, ce = config_resolve({initial_stream_capacity = 0})
	testing.expect_value(t, ce.kind, .None)
	testing.expect_value(t, config.initial_stream_capacity, 0)
	testing.expect_value(t, config.limits.streams, 128)

	for capacity in ([3]int{-1, MAX_LOCAL_ITEMS + 1, max(int)}) {
		_, e := config_resolve({initial_stream_capacity = capacity})
		testing.expect_value(t, e.kind, .Invalid_Config)
	}

	// Every configured dimension rejects signed/overflow-sized local values.
	for dimension in 0 ..< 17 {
		for value in ([2]int{-1, max(int)}) {
			limits := DEFAULT_LIMITS

			switch dimension {
			case 0:
				limits.frame_payload_bytes = value
			case 1:
				limits.streams = value
			case 2:
				limits.reserved_streams = value
			case 3:
				limits.header_block_bytes = value
			case 4:
				limits.header_list_bytes = value
			case 5:
				limits.header_fields = value
			case 6:
				limits.hpack_table_bytes = value
			case 7:
				limits.retained_body_bytes = value
			case 8:
				limits.body_chunks = value
			case 9:
				limits.events = value
			case 10:
				limits.control_frames = value
			case 11:
				limits.pending_settings = value
			case 12:
				limits.pending_pings = value
			case 13:
				limits.continuation_frames = value
			case 14:
				limits.work_per_feed = value
			case 15:
				limits.unproductive_refund = value
			case 16:
				limits.receive_window_bytes = value
			}

			_, e := limits_resolve(limits)
			testing.expect_value(t, e.kind, .Invalid_Config)
			testing.expect_value(t, e.scope, .Local)
		}
	}

	for size in ([2]int{16384, int(MAX_FRAME_SIZE)}) {
		limits := DEFAULT_LIMITS
		limits.frame_payload_bytes = size
		testing.expect_value(t, limits_validate(limits).kind, .None)
	}

	for size in ([2]int{16383, int(MAX_FRAME_SIZE) + 1}) {
		limits := DEFAULT_LIMITS
		limits.frame_payload_bytes = size
		testing.expect_value(t, limits_validate(limits).kind, .Invalid_Config)
	}

	// HPACK hard bounds must match outer config rather than fail much later.
	limits := DEFAULT_LIMITS
	limits.hpack_table_bytes = int(hpack.MAX_TABLE_BYTES) + 1
	testing.expect_value(t, limits_validate(limits).kind, .Invalid_Config)
	hp := hpack.DEFAULT_LIMITS
	testing.expect_value(t, hpack.limits_validate(hp).kind, .None)
	hp.table_bytes, hp.fields, hp.string_bytes = 0, 0, 0
	hp.encoded_block_bytes, hp.decoded_field_bytes = 0, 0
	testing.expect_value(t, hpack.limits_validate(hp).kind, .None)

	for dimension in 0 ..< 6 {
		hp = hpack.DEFAULT_LIMITS

		switch dimension {
		case 0:
			hp.table_bytes = hpack.MAX_TABLE_BYTES + 1
		case 1:
			hp.encoded_block_bytes = hpack.MAX_ENCODED_BLOCK_BYTES + 1
		case 2:
			hp.decoded_field_bytes = hpack.MAX_DECODED_FIELD_BYTES + 1
		case 3:
			hp.fields = hpack.MAX_FIELDS + 1
		case 4:
			hp.string_bytes = hpack.MAX_STRING_BYTES + 1
		case 5:
			hp.integer_octets = hpack.MAX_INTEGER_OCTETS + 1
		}

		testing.expect_value(t, hpack.limits_validate(hp).kind, .Invalid_Config)
	}

	hp = hpack.DEFAULT_LIMITS
	hp.integer_octets = 0
	testing.expect_value(t, hpack.limits_validate(hp).kind, .Invalid_Config)
}
