package http3

import "core:fmt"
import "core:log"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:encoding/hex"

// libnghttp3 is the peer. These bytes are either that library's output or
// RFC 9204 appendix B literals. This package does not encode them first.

// temp_path names a file in the run's own temporary directory. The harness
// gives every run its own TMPDIR, so concurrent runs and worktrees never share
// a file. The path lives in the temporary allocator.
temp_path :: proc(name: string) -> string {
	tmp := os.get_env("TMPDIR", context.temp_allocator)

	if tmp == "" {
		tmp = "/tmp"
	}

	return fmt.tprintf("%s/%s", strings.trim_right(tmp, "/"), name)
}

peer_bin :: proc() -> string {
	return temp_path("okami94-nghttp3-peer")
}

take_line :: proc(src: ^string) -> (line: string, ok: bool) {
	if src == nil || len(src^) == 0 {
		return "", false
	}
	n := 0
	for n < len(src^) && src^[n] != '\n' {
		n += 1
	}
	line = src^[:n]
	next := n
	if next < len(src^) {
		next += 1
	}
	src^ = src^[next:]
	if len(line) > 0 && line[len(line) - 1] == '\r' {
		line = line[:len(line) - 1]
	}

	return line, true
}

hex_text :: proc(dst: []u8, src: []u8) -> string {
	digits := "0123456789abcdef"
	assert(len(dst) >= len(src) * 2)

	for value, index in src {
		dst[index * 2] = digits[value >> 4]
		dst[index * 2 + 1] = digits[value & 0x0f]
	}

	if len(src) == 0 {
		return "-"
	}

	return string(dst[:len(src) * 2])
}

// The peer is one binary at one path: tests run concurrently, so one of them
// builds it while the others wait, and none execs it while it is written.
@(private = "file")
peer_once: sync.Once
@(private = "file")
peer_built: bool

peer_build :: proc(t: ^testing.T) -> bool {
	if _, found := interop_library(t, .Nghttp3); !found {
		return false
	}

	sync.once_do_without_data(&peer_once, peer_build_once)
	testing.expect(t, peer_built, "the nghttp3 peer was built (the first build logged why not)")
	return peer_built
}

@(private = "file")
peer_build_once :: proc() {
	flags, _ := interop_library(nil, .Nghttp3)
	command: [dynamic]string
	defer delete(command)
	append(&command, "clang", "-std=c11", "-O2", #directory + "/../../../tests/integration/http/v3/peer_nghttp3.c")
	append(&command, ..flags)
	append(&command, "-o", peer_bin())
	state, stdout, stderr, err := os.process_exec({command = command[:]}, context.allocator)
	defer delete(stdout)
	defer delete(stderr)

	if err != nil || !state.exited || state.exit_code != 0 || !state.success {
		log.errorf("building the nghttp3 peer: %v %s", err, string(stderr))
		return
	}

	peer_built = true
}

peer_exec :: proc(t: ^testing.T, dst: []u8, args: ..string) -> (out: string, ok: bool) {
	argv: [24]string

	if len(args) + 1 > len(argv) {
		testing.expect(t, false, "peer argv")
		return "", false
	}

	argv[0] = peer_bin()
	for arg, index in args {
		argv[index + 1] = arg
	}
	state, stdout, stderr, err := os.process_exec({command = argv[:len(args) + 1]}, context.allocator)
	defer delete(stdout)
	defer delete(stderr)

	if err != nil || !state.exited || state.exit_code != 0 || !state.success {
		message := string(stderr)
		if len(message) == 0 {
			message = "nghttp3 peer failed"
		}
		testing.expect(t, false, message)
		return "", false
	}

	if len(stdout) > len(dst) {
		testing.expect(t, false, "nghttp3 peer output")
		return "", false
	}

	copy(dst[:len(stdout)], stdout)

	return string(dst[:len(stdout)]), true
}

peer_fields :: proc(t: ^testing.T, text: string, storage: []u8) -> (fields: [8]Field, count: int, ok: bool) {
	rest := text
	used := 0

	for {
		line, more := take_line(&rest)
		if !more {
			break
		}
		if line == "OK" {
			return fields, count, true
		}

		if len(line) < 3 || line[:2] != "F " {
			testing.expect(t, false, line)
			return fields, count, false
		}

		body := line[2:]
		space := -1

		for ch, index in body {
			if ch == ' ' {
				space = index
				break
			}
		}

		if space <= 0 || count >= len(fields) {
			testing.expect(t, false, line)
			return fields, count, false
		}

		name := codec_hex(body[:space], storage[used:])
		used += len(name)
		value := codec_hex(body[space + 1:], storage[used:])
		used += len(value)
		fields[count].name = string(name)
		fields[count].value = string(value)
		count += 1
	}

	testing.expect(t, false, "nghttp3 decode missing OK")

	return fields, count, false
}

expect_same_fields :: proc(t: ^testing.T, got: []Field, want: []Field) {
	testing.expect_value(t, len(got), len(want))
	n := len(got) if len(got) < len(want) else len(want)

	for index in 0 ..< n {
		testing.expect(t, got[index].name == want[index].name && got[index].value == want[index].value)
	}
}

keep_fields :: proc(fields: []Field, stable: []u8) -> (kept: [8]Field, count: int, ok: bool) {
	used := 0
	if len(fields) > len(kept) {
		return kept, 0, false
	}

	for field, index in fields {
		if used + len(field.name) + len(field.value) > len(stable) {
			return kept, 0, false
		}
		name_dst := stable[used:][:len(field.name)]
		copy(name_dst, transmute([]u8)field.name)
		kept[index].name = string(name_dst)
		used += len(field.name)
		value_dst := stable[used:][:len(field.value)]
		copy(value_dst, transmute([]u8)field.value)
		kept[index].value = string(value_dst)
		used += len(field.value)
		kept[index].never_indexed = field.never_indexed
	}

	return kept, len(fields), true
}

decode_peer_block :: proc(
	t: ^testing.T,
	capacity: u32,
	blocked: int,
	stream: u64,
	enc_hex, block_hex: string,
	headers: bool,
	kind: Section_Kind,
	stable: []u8,
) -> (
	fields: [8]Field,
	count: int,
	ok: bool,
) {
	entries: [16]Entry
	table_storage: [512]u8
	blocked_slots: [4]Blocked_Stream
	scratch: [512]u8
	dec: Decoder
	decoded_fields: [8]Field
	if blocked < 0 || blocked > len(blocked_slots) {
		testing.expect(t, false, "blocked")
		return fields, 0, false
	}
	if error := decoder_init(
		&dec,
		entries[:],
		table_storage[:],
		blocked_slots[:blocked],
		capacity,
		nil,
		DEFAULT_LIMITS,
	); error.kind != .None {
		testing.expect(t, false, "decoder_init")
		return fields, 0, false
	}
	if enc_hex != "-" {
		raw: [512]u8
		wire := codec_hex(enc_hex, raw[:])

		if error := qpack_feed(&dec.table, wire, scratch[:], dec.limits); error.kind != .None {
			testing.expect(t, false, "encoder stream")
			return fields, 0, false
		}
	}
	block_raw: [512]u8
	block := codec_hex(block_hex, block_raw[:])
	field_storage: [512]u8
	decoded_count: int
	decoded: Error
	if headers {
		decoded_count, _, _, _, decoded = headers_decode(
			&dec,
			stream,
			block,
			decoded_fields[:],
			field_storage[:],
			kind,
			true,
		)
	} else {
		decoded_count, _, _, _, decoded = block_decode(&dec, stream, block, decoded_fields[:], field_storage[:], true)
	}
	testing.expect(t, decoded.kind == .None)
	if decoded.kind != .None {
		return fields, 0, false
	}
	fields, count, ok = keep_fields(decoded_fields[:decoded_count], stable)
	testing.expect(t, ok)
	return fields, count, ok
}

@(test)
h3_nghttp3_peer :: proc(t: ^testing.T) {
	if !peer_build(t) {
		return
	}
	out: [2048]u8
	version, version_ok := peer_exec(t, out[:], "version")
	testing.expect(t, version_ok && version == "1.19.0\n")
	if !version_ok {
		return
	}

	request := [?]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":path", "/index.html", false},
		{":authority", "www.example.com", false},
	}

	encoded, encode_ok := peer_exec(
		t,
		out[:],
		"encode",
		"0",
		"1",
		"0",
		":method",
		"GET",
		":scheme",
		"https",
		":path",
		"/index.html",
		":authority",
		"www.example.com",
	)
	if !encode_ok {
		return
	}
	rest := encoded
	enc_line, enc_ok := take_line(&rest)
	block_line, block_ok := take_line(&rest)
	testing.expect(
		t,
		enc_ok &&
		block_ok &&
		len(enc_line) > 2 &&
		enc_line[:2] == "E " &&
		len(block_line) > 2 &&
		block_line[:2] == "B ",
	)
	if !enc_ok || !block_ok {
		return
	}
	stable: [512]u8
	ours, ours_count, ours_ok := decode_peer_block(t, 0, 1, 0, enc_line[2:], block_line[2:], true, .Request, stable[:])
	if !ours_ok {
		return
	}
	expect_same_fields(t, ours[:ours_count], request[:])

	enc: Encoder
	ee: [8]Entry
	es: [256]u8
	er: [4]Section_Ref
	testing.expect(t, encoder_init(&enc, ee[:], es[:], er[:], 0, 1, DEFAULT_LIMITS).kind == .None)
	wire: [128]u8
	n, encoded_error := headers_encode(&enc, 0, wire[:], request[:], .Request)
	testing.expect(t, encoded_error.kind == .None)
	if encoded_error.kind != .None {
		return
	}
	block_hex: [256]u8
	block_text := hex_text(block_hex[:], wire[:n])
	peer_out, peer_ok := peer_exec(t, out[:], "decode", "0", "1", "0", "-", block_text)
	if !peer_ok {
		return
	}
	peer_storage: [512]u8
	peer, peer_count, parsed := peer_fields(t, peer_out, peer_storage[:])
	if !parsed {
		return
	}
	expect_same_fields(t, peer[:peer_count], request[:])

	// RFC 9204 appendix B.1 and B.2. Literals, not output from headers_encode.
	b1 := [?]Field{{":path", "/index.html", false}}
	b1_ours, b1_count, b1_ok := decode_peer_block(
		t,
		0,
		1,
		0,
		"-",
		"0000510b2f696e6465782e68746d6c",
		false,
		.Request,
		stable[:],
	)
	if !b1_ok {
		return
	}
	expect_same_fields(t, b1_ours[:b1_count], b1[:])
	b1_peer, b1_peer_ok := peer_exec(t, out[:], "decode", "0", "1", "0", "-", "0000510b2f696e6465782e68746d6c")
	if !b1_peer_ok {
		return
	}
	b1_peer_fields, b1_peer_count, b1_parsed := peer_fields(t, b1_peer, peer_storage[:])
	if !b1_parsed {
		return
	}
	expect_same_fields(t, b1_peer_fields[:b1_peer_count], b1[:])

	b2 := [?]Field{{":authority", "www.example.com", false}, {":path", "/sample/path", false}}
	b2_enc := "3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468"
	b2_block := "03811011"
	b2_ours, b2_count, b2_ok := decode_peer_block(t, 220, 4, 4, b2_enc, b2_block, false, .Request, stable[:])
	if !b2_ok {
		return
	}
	expect_same_fields(t, b2_ours[:b2_count], b2[:])
	b2_peer, b2_peer_ok := peer_exec(t, out[:], "decode", "220", "4", "4", b2_enc, b2_block)
	if !b2_peer_ok {
		return
	}
	b2_peer_fields, b2_peer_count, b2_parsed := peer_fields(t, b2_peer, peer_storage[:])
	if !b2_parsed {
		return
	}
	expect_same_fields(t, b2_peer_fields[:b2_peer_count], b2[:])

	custom_request := [?]Field {
		{":method", "GET", false},
		{":scheme", "https", false},
		{":path", "/", false},
		{"custom-key", "custom-value", false},
	}

	dyn_text, dyn_ok := peer_exec(
		t,
		out[:],
		"encode",
		"220",
		"4",
		"8",
		":method",
		"GET",
		":scheme",
		"https",
		":path",
		"/",
		"custom-key",
		"custom-value",
	)
	if !dyn_ok {
		return
	}
	rest = dyn_text
	enc_line, enc_ok = take_line(&rest)
	block_line, block_ok = take_line(&rest)
	testing.expect(t, enc_ok && block_ok && len(enc_line) > 2 && len(block_line) > 2)
	if !enc_ok || !block_ok {
		return
	}
	dyn_ours, dyn_count, dyn_ours_ok := decode_peer_block(
		t,
		220,
		4,
		8,
		enc_line[2:],
		block_line[2:],
		true,
		.Request,
		stable[:],
	)
	if !dyn_ours_ok {
		return
	}
	expect_same_fields(t, dyn_ours[:dyn_count], custom_request[:])

	dyn_enc: Encoder
	dyn_entries: [16]Entry
	dyn_storage: [512]u8
	dyn_refs: [4]Section_Ref
	testing.expect(
		t,
		encoder_init(&dyn_enc, dyn_entries[:], dyn_storage[:], dyn_refs[:], 220, 4, DEFAULT_LIMITS).kind == .None,
	)
	stream: [256]u8
	total := 0
	wrote, set_error := encoder_set_capacity(&dyn_enc, stream[total:], 220)
	testing.expect(t, set_error.kind == .None && wrote > 0)
	total += wrote
	scratch: [256]u8
	wrote, set_error = encoder_insert(&dyn_enc, stream[total:], scratch[:], "custom-key", "custom-value")
	testing.expect(t, set_error.kind == .None && wrote > 0)
	if set_error.kind != .None {
		return
	}
	total += wrote
	dyn_wire: [256]u8
	wrote, set_error = headers_encode(&dyn_enc, 8, dyn_wire[:], custom_request[:], .Request)
	testing.expect(t, set_error.kind == .None)
	if set_error.kind != .None {
		return
	}
	enc_hex_buf: [512]u8
	block_hex_buf: [512]u8
	back, back_ok := peer_exec(
		t,
		out[:],
		"decode",
		"220",
		"4",
		"8",
		hex_text(enc_hex_buf[:], stream[:total]),
		hex_text(block_hex_buf[:], dyn_wire[:wrote]),
	)
	if !back_ok {
		return
	}
	back_fields, back_count, back_parsed := peer_fields(t, back, peer_storage[:])
	if !back_parsed {
		return
	}
	expect_same_fields(t, back_fields[:back_count], custom_request[:])
}

@(private)
qpack_feed :: proc(table: ^Table, src, scratch: []u8, limits: Limits) -> Error {
	rest := src

	for len(rest) > 0 {
		n, decoded := encoder_stream_decode(table, rest, scratch, limits, true)
		if decoded.kind != .None {
			return decoded
		}
		if n <= 0 {
			return connection_error(.Qpack_Encoder_Stream_Error)
		}
		rest = rest[n:]
	}

	return {}
}

@(private)
codec_hex :: proc(text: string, dst: []u8) -> []u8 {
	decoded, ok := hex.decode_into_buffer(transmute([]u8)text, dst)
	assert(ok)

	return decoded
}
