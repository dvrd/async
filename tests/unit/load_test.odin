package async

import "core:mem"
import "core:sync"
import "core:testing"
import http2 "http/v2"

// The gauge counts the requested size, and free returns the backing block,
// header included. A resize moves the count by the difference.
@(test)
load_gauge_follows_alloc_free_and_resize :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	gauge: Load_Gauge
	source := Load_Source {
		gauge   = &gauge,
		backing = mem.tracking_allocator(&track),
	}
	allocator := load_allocator(&source)
	features := mem.query_features(allocator)
	testing.expect(t, .Free in features && .Resize in features && .Query_Info in features, "free, resize and query")

	block := make([]u8, 64, allocator)
	testing.expect(t, len(block) == 64, "64 bytes")
	// Aligned past the header's own alignment, so the padding is real and the
	// gauge still counts 100, not the padding.
	aligned, err := mem.alloc(100, 64, allocator)
	testing.expect(t, err == nil && uintptr(aligned) % 64 == 0, "an aligned allocation")
	testing.expect_value(t, sync.atomic_load(&gauge.bytes), i64(164))

	grown, resize_err := mem.resize(aligned, 100, 40, 64, allocator)
	testing.expect(t, resize_err == nil, "resize")
	testing.expect_value(t, sync.atomic_load(&gauge.bytes), i64(104))
	mem.free(grown, allocator)
	delete(block, allocator)
	testing.expect_value(t, sync.atomic_load(&gauge.bytes), i64(0))
	testing.expect_value(t, track.current_memory_allocated, i64(0))

	nothing, nothing_err := mem.alloc(0, 8, allocator)
	testing.expect(t, nothing_err == nil && nothing == nil, "a zero allocation")
	testing.expect(t, load_free(nil) == nil, "freeing nothing")
}

// The HTTP/2 engine accepts the wrapper: it advertises Free and it is not an arena.
@(test)
load_allocator_is_accepted_by_http2_resources :: proc(t: ^testing.T) {
	gauge: Load_Gauge
	source := Load_Source {
		gauge   = &gauge,
		backing = context.allocator,
	}
	owner: http2.Resources
	testing.expect_value(t, http2.resources_init(&owner, {}, load_allocator(&source)).kind, http2.Error_Kind.None)
	http2.resources_destroy(&owner)
	testing.expect_value(t, sync.atomic_load(&gauge.bytes), i64(0))
}
