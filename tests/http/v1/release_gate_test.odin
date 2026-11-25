package v1

import "core:mem"
import "core:os"
import "core:testing"

// Release-gate rows. A skipped or unsupported row is not a pass.
Gate_Outcome :: enum {
	Pass,
	Skipped,
	Unsupported,
}

@(private)
H1_Release_OOM :: struct {
	calls: int,
}

@(private)
h1_release_oom :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]u8,
	mem.Allocator_Error,
) {
	state := cast(^H1_Release_OOM)data
	_ = loc
	if mode == .Alloc || mode == .Alloc_Non_Zeroed || mode == .Resize {
		state.calls += 1
		return nil, .Out_Of_Memory
	}
	return nil, nil
}

@(private)
h1_release_header_closed :: proc(src: []u8) -> bool {
	head, consumed, err := response_header_decode(src)

	if err.kind != .None {
		return consumed == 0
	}

	return consumed > 0 && consumed <= len(src) && head.status >= 100 && head.status <= 599
}

@(private)
h1_release_tally :: proc(rows: []Gate_Outcome) -> (pass, skipped, unsupported: int) {
	for row in rows {
		switch row {
		case .Pass:
			pass += 1
		case .Skipped:
			skipped += 1
		case .Unsupported:
			unsupported += 1
		}
	}

	return
}

@(test)
h1_release_gate :: proc(t: ^testing.T) {
	seed := transmute([]u8)string("HTTP/1.1 204 No Content\r\n\r\n")
	testing.expect(t, h1_release_header_closed(seed), "valid response head rejected")

	corpus_passes := 0
	frame: [96]u8
	copy(frame[:], seed)

	for index in 0 ..< len(seed) {
		saved := frame[index]

		for replacement in ([]u8{0x00, 0xff, ' ', '\n'}) {
			frame[index] = replacement
			testing.expect(t, h1_release_header_closed(frame[:len(seed)]), "mutated response head committed")
			corpus_passes += 1
		}

		frame[index] = saved
	}

	bad_length := transmute([]u8)string("HTTP/1.1 200 OK\r\nContent-Length: no\r\n\r\n")
	_, consumed, err := response_header_decode(bad_length)
	testing.expect(t, err.kind == .Invalid_Content_Length && consumed == 0, "non-numeric content-length accepted")
	corpus_passes += 1

	preface := transmute([]u8)string("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
	_, consumed, err = response_header_decode(preface)
	testing.expect(t, err.kind != .None && consumed == 0, "HTTP/2 preface accepted as HTTP/1")
	unsupported := Gate_Outcome.Unsupported if err.kind != .None else .Pass

	oom: H1_Release_OOM
	allocator := mem.Allocator {
		procedure = h1_release_oom,
		data      = &oom,
	}

	previous := context
	context.allocator = allocator
	context.temp_allocator = allocator
	defer context = previous
	allocation_pass := h1_release_header_closed(seed) && h1_release_header_closed(bad_length)

	if oom.calls != 0 {
		allocation_pass = false
	}

	testing.expect(t, allocation_pass, "header decode consulted a failing allocator")
	context = previous

	state: Chunk_Decoder
	body: [8]u8
	testing.expect_value(t, chunk_decoder_init(&state, 8).kind, .None)
	context.allocator = allocator
	context.temp_allocator = allocator
	_, written, done, chunk_err := chunk_decoder_feed(&state, transmute([]u8)string("zz\r\n"), body[:])
	testing.expect(t, chunk_err.kind == .Invalid_Chunk && !done && written == 0)
	testing.expect_value(t, oom.calls, 0)
	context = previous

	linux := Gate_Outcome.Pass if ODIN_OS == .Linux else .Skipped
	peer_present := os.exists("/usr/lib/libcurl.4.dylib")
	peer := Gate_Outcome.Skipped
	testing.expect(t, !peer_present, "libcurl peer was not executed")
	rows := [?]Gate_Outcome{.Pass, .Pass, unsupported, linux, peer}
	pass, skipped, refused := h1_release_tally(rows[:])
	want_pass := 3 if linux == .Pass else 2
	testing.expect_value(t, pass, want_pass)
	testing.expect(t, skipped >= 1 && refused == 1)
	testing.expect(t, pass + skipped + refused == len(rows))
	testing.expect(t, corpus_passes == len(seed) * 4 + 1)
	testing.expect(t, linux != .Pass || ODIN_OS == .Linux)
	testing.expect(t, peer != .Pass)
	testing.expect(t, unsupported != .Pass)
}
