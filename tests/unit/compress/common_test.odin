package async_compress

import "core:bytes"
import "core:mem"
import "core:testing"

@(test)
configuration_rejection_alias_directions_and_reinitialization_are_atomic :: proc(t: ^testing.T) {
	d: Gzip_Decoder
	_ = inflate_gzip_decoder_init(&d)
	before := d
	for config in ([]Gzip_Decoder_Config{
		{1000, 1000, 9, 1}, {1000, 1000, (1<<20)+1, 1},
		{1000, 1000, 8192, 0}, {1000, 1000, 8192, 1025},
	}) {
		testing.expect_value(t, inflate_gzip_decoder_init(&d, config), .Invalid_Config)
		testing.expect(t, bytes.equal(mem.byte_slice(&d, size_of(d)), mem.byte_slice(&before, size_of(before))))
	}
	buffer: [64]u8
	for &b in buffer {b = 0xa5}
	bytes_before := buffer
	for reverse in ([2]bool{false, true}) {
		input, output := buffer[:20], buffer[4:24]
		if reverse {input, output = output, input}
		r := inflate_gzip_decoder_step(&d, input, output, false)
		testing.expect_value(t, r.err, .Overlapping_Buffers)
		testing.expect(t, bytes.equal(mem.byte_slice(&d, size_of(d)), mem.byte_slice(&before, size_of(before))))
		testing.expect(t, bytes.equal(buffer[:], bytes_before[:]))
		raw: Inflate_Decoder
		_ = inflate_decoder_init(&raw, 1000, 1000)
		raw_before := raw
		rr := inflate_decoder_step(&raw, input, output, false)
		testing.expect_value(t, rr.err, .Overlapping_Buffers)
		testing.expect(t, bytes.equal(mem.byte_slice(&raw, size_of(raw)), mem.byte_slice(&raw_before, size_of(raw_before))))
		testing.expect(t, bytes.equal(buffer[:], bytes_before[:]))
	}
	failed := inflate_gzip_decoder_step(&d, small_gzip[:1], buffer[:], true)
	testing.expect_value(t, failed.err, .Truncated)
	testing.expect_value(t, inflate_gzip_decoder_init(&d), .None)
	complete := inflate_gzip_decoder_step(&d, small_gzip, buffer[:], true)
	testing.expect(t, complete.err == .None && complete.status == .Done)
	testing.expect(t, bytes.equal(buffer[:complete.produced], small))
}
