package http3

import "core:testing"

@(test)
h3_settings_decode_single_pass_contract :: proc(t: ^testing.T) {
	dst: [4]Setting
	good := [?]u8{0x06, 0x40, 0x64, 0x01, 0x07}
	count, error := settings_decode(good[:], dst[:])
	testing.expect(t, error.kind == .None && count == 2)
	testing.expect(t, dst[0] == Setting{6, 100} && dst[1] == Setting{1, 7})

	// Scan errors win over an undersized destination and leave dst untouched.
	duplicate := [?]u8{0x01, 0x01, 0x01, 0x02}
	before := dst
	_, error = settings_decode(duplicate[:], dst[:1])
	testing.expect(t, error.code == .H3_Settings_Error)
	_, error = settings_decode(duplicate[:], dst[:])
	testing.expect(t, error.code == .H3_Settings_Error && dst == before)
	truncated := [?]u8{0x01}
	_, error = settings_decode(truncated[:], dst[:])
	testing.expect(t, error.code == .H3_Frame_Error && dst == before)

	_, error = settings_decode(good[:], dst[:1])
	testing.expect_value(t, error.kind, Error_Kind.Destination_Undersized)
	testing.expect(t, dst == before)
}

@(test)
h3_string_entry_points_validate_limits :: proc(t: ^testing.T) {
	bad := DEFAULT_LIMITS
	bad.max_string_bytes = 0
	dst: [32]u8
	wire := [?]u8{0x01, 'a'}

	_, size_error := string_size("a", 7, false, bad)
	testing.expect_value(t, size_error.kind, Error_Kind.Invalid_Config)
	_, encode_error := string_encode(dst[:], "a", 7, 0, false, bad)
	testing.expect_value(t, encode_error.kind, Error_Kind.Invalid_Config)
	_, _, measure_error := string_measure(wire[:], 7, bad)
	testing.expect_value(t, measure_error.kind, Error_Kind.Invalid_Config)
	_, _, decode_error := string_decode(dst[:], wire[:], 7, bad)
	testing.expect_value(t, decode_error.kind, Error_Kind.Invalid_Config)
	_, _, _, _, parse_error := string_parse(wire[:], 7, bad)
	testing.expect_value(t, parse_error.kind, Error_Kind.Invalid_Config)

	value, consumed, ok := string_decode(dst[:], wire[:], 7, DEFAULT_LIMITS)
	testing.expect(t, ok.kind == .None && value == "a" && consumed == 2)
}
