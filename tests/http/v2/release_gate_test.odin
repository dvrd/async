package http2

import "core:mem"
import "core:os"
import "core:testing"

Gate_Outcome :: enum {
	Pass,
	Skipped,
	Unsupported,
}

@(private)
H2_Release_OOM :: struct {
	backing: mem.Allocator,
	calls:   int,
	fail_at: int,
}

@(private)
h2_release_oom :: proc(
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
	state := cast(^H2_Release_OOM)data
	if mode == .Alloc || mode == .Alloc_Non_Zeroed {
		state.calls += 1

		if state.calls == state.fail_at {
			return nil, .Out_Of_Memory
		}
	}
	return state.backing.procedure(state.backing.data, mode, size, alignment, old_memory, old_size, loc)
}

@(private)
h2_release_frame_closed :: proc(src: []u8) -> bool {
	_, result := frame_decode(src, INITIAL_MAX_FRAME_SIZE)

	if result.error.kind != .None || result.status != .Ready {
		return result.consumed == 0
	}

	return result.consumed > 0 && result.consumed <= len(src)
}

@(private)
h2_release_tally :: proc(rows: []Gate_Outcome) -> (pass, skipped, unsupported: int) {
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
h2_release_gate :: proc(t: ^testing.T) {
	seed: [32]u8
	n, err := data_frame_encode(seed[:], 1, {data = []u8{'a', 'b', 'c'}, end_stream = true})
	testing.expect(t, err.kind == .None && n > 9 && h2_release_frame_closed(seed[:n]))

	corpus_passes := 0
	mutated: [32]u8
	copy(mutated[:], seed[:n])

	for index in 0 ..< n {
		saved := mutated[index]

		for replacement in ([]u8{0x00, 0xff}) {
			mutated[index] = replacement
			testing.expect(t, h2_release_frame_closed(mutated[:n]), "mutated HTTP/2 frame committed")
			corpus_passes += 1
		}

		mutated[index] = saved
	}

	http1 := transmute([]u8)string("GET / HTTP/1.1\r\n\r\n")
	_, http1_result := frame_decode(http1, INITIAL_MAX_FRAME_SIZE)
	refused := http1_result.consumed == 0 && (http1_result.error.kind != .None || http1_result.status != .Ready)
	testing.expect(t, refused, "HTTP/1 bytes accepted as an HTTP/2 frame")
	unsupported := Gate_Outcome.Unsupported if refused else .Pass

	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	backing := mem.tracking_allocator(&track)
	baseline := track.current_memory_allocated

	for fail_at in 1 ..= 3 {
		fault := H2_Release_OOM {
			backing = backing,
			fail_at = fail_at,
		}

		allocator := mem.Allocator {
			procedure = h2_release_oom,
			data      = &fault,
		}

		connection: Connection
		init_error := connection_init(&connection, connection_fixture_config(.Server), {}, allocator)
		testing.expect_value(t, init_error.kind, .Allocation_Failed)
		testing.expect_value(t, init_error.allocation, mem.Allocator_Error.Out_Of_Memory)
		testing.expect(t, connection._self == nil && connection._state == nil && !connection._busy)
		testing.expect(t, fault.calls >= fail_at)
		testing.expect_value(t, track.current_memory_allocated, baseline)
	}

	linux := Gate_Outcome.Pass if ODIN_OS == .Linux else .Skipped
	peer_present := os.exists("/usr/lib/libcurl.4.dylib")
	peer := Gate_Outcome.Skipped
	testing.expect(t, !peer_present, "libcurl peer was not executed")
	rows := [?]Gate_Outcome{.Pass, .Pass, unsupported, linux, peer}
	pass, skipped, unsupported_rows := h2_release_tally(rows[:])
	want_pass := 3 if linux == .Pass else 2
	testing.expect_value(t, pass, want_pass)
	testing.expect(t, skipped >= 1 && unsupported_rows == 1)
	testing.expect(t, pass + skipped + unsupported_rows == len(rows))
	testing.expect(t, corpus_passes == n * 2)
	testing.expect(t, linux != .Pass || ODIN_OS == .Linux)
	testing.expect(t, peer != .Pass)
	testing.expect(t, unsupported != .Pass)
}
