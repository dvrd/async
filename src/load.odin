package async

// A per-server count of bytes no budget scope charges: TLS, Stream staging,
// an unmanaged HTTP/2 connection and HTTP/3. mem.free does not pass the size,
// so each block carries its size in a header placed immediately before the
// pointer the caller sees. Free is then one subtraction and one backing free.
// A linked list of allocations would be the budget Binding's find_header walk,
// which stays per connection and is not used here.
//
// The header records the backing allocator. A Load_Source's backing may change
// after a block was allocated (a connection's stream and its HTTP/2 facade can
// use different allocators); free follows the header, not the source.
// The requested size is what the gauge counts, not the alignment padding.

import "core:mem"
import "core:sync"

// Bytes held. Adds and subtracts are atomic. Do not move it while a source
// or a header still points at it.
@(private)
Load_Gauge :: struct {
	bytes: i64,
}

// One counting allocator. Do not move it while an allocator's data points at
// it. gauge is the server's counter; backing allocates the real blocks.
@(private)
Load_Source :: struct {
	gauge:   ^Load_Gauge,
	backing: mem.Allocator,
}

@(private)
Load_Header :: struct {
	base:      rawptr,
	size:      int,
	alignment: int,
	gauge:     ^Load_Gauge,
	backing:   mem.Allocator,
}

@(private)
load_allocator :: proc(source: ^Load_Source) -> mem.Allocator {
	return { procedure = load_allocator_proc, data = source }
}

@(private)
load_gauge_add :: proc(gauge: ^Load_Gauge, n: i64) {
	if gauge != nil && n != 0 {
		sync.atomic_add(&gauge.bytes, n)
	}
}

@(private)
load_header :: proc(user: rawptr) -> ^Load_Header {
	return cast(^Load_Header)(uintptr(user) - size_of(Load_Header))
}

// total is the backing allocation: the header, the caller's bytes and enough
// padding to align the pointer the caller sees (and, with it, the header).
@(private)
load_span :: proc(size, alignment: int) -> (total, user_align: int, ok: bool) {
	if size < 0 || alignment < 1 || !mem.is_power_of_two(uintptr(alignment)) {
		return 0, 0, false
	}

	user_align = max(alignment, align_of(Load_Header))
	overhead := size_of(Load_Header) + user_align - 1

	if size > max(int) - overhead {
		return 0, user_align, false
	}

	return size + overhead, user_align, true
}

@(private)
load_alloc :: proc(source: ^Load_Source, size, alignment: int, zeroed: bool) -> ([]u8, mem.Allocator_Error) {
	if source == nil || source.backing.procedure == nil {
		return nil, .Invalid_Argument
	}

	if size == 0 {
		return nil, nil
	}

	total, user_align, ok := load_span(size, alignment)

	if !ok {
		return nil, .Invalid_Argument if size < 0 || alignment < 1 || !mem.is_power_of_two(uintptr(alignment)) else .Out_Of_Memory
	}

	storage: []u8
	allocation: mem.Allocator_Error
	if zeroed {
		storage, allocation = mem.alloc_bytes(total, align_of(Load_Header), source.backing)
	} else {
		storage, allocation = mem.alloc_bytes_non_zeroed(total, align_of(Load_Header), source.backing)
		if allocation == .Mode_Not_Implemented {
			storage, allocation = mem.alloc_bytes(total, align_of(Load_Header), source.backing)
		}
	}

	base := raw_data(storage)

	if allocation != nil || base == nil || len(storage) < total {
		if base != nil {
			mem.free(base, source.backing)
		}

		return nil, .Out_Of_Memory if allocation == nil else allocation
	}

	user := mem.align_forward(rawptr(uintptr(base) + size_of(Load_Header)), uintptr(user_align))
	header := load_header(user)
	header^ = {
		base      = base,
		size      = size,
		alignment = alignment,
		gauge     = source.gauge,
		backing   = source.backing,
	}

	result := ([^]u8)(user)[:size]

	if zeroed {
		mem.zero_slice(result)
	}

	load_gauge_add(source.gauge, i64(size))

	return result, nil
}

@(private)
load_free :: proc(user: rawptr) -> mem.Allocator_Error {
	if user == nil {
		return nil
	}

	header := load_header(user)
	size := header.size
	gauge := header.gauge
	base := header.base
	backing := header.backing
	load_gauge_add(gauge, -i64(size))
	if error := mem.free(base, backing); error != nil {
		// A backing free that fails does not take the block. Put the bytes back.
		load_gauge_add(gauge, i64(size))
		return error
	}

	return nil
}

@(private)
load_resize :: proc(source: ^Load_Source, old_memory: rawptr, old_size, size, alignment: int, zeroed: bool) -> ([]u8, mem.Allocator_Error) {
	if old_memory == nil {
		if old_size != 0 {
			return nil, .Invalid_Argument
		}

		return load_alloc(source, size, alignment, zeroed)
	}

	if size == 0 {
		return nil, load_free(old_memory)
	}

	if alignment < 1 || !mem.is_power_of_two(uintptr(alignment)) {
		return nil, .Invalid_Argument
	}

	header := load_header(old_memory)

	if old_size != 0 && old_size != header.size {
		return nil, .Invalid_Argument
	}

	if size == header.size && uintptr(old_memory) % uintptr(alignment) == 0 {
		return ([^]u8)(old_memory)[:size], nil
	}

	grown, error := load_alloc(source, size, alignment, zeroed)

	if error != nil {
		return nil, error
	}

	kept := min(header.size, size)
	mem.copy(raw_data(grown), old_memory, kept)
	if error = load_free(old_memory); error != nil {
		_ = load_free(raw_data(grown))
		return nil, error
	}

	return grown, nil
}

@(private)
load_allocator_proc :: proc(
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
	_ = loc
	source := cast(^Load_Source)data

	switch mode {
	case .Query_Features:
		if old_memory == nil {
			return nil, .Invalid_Argument
		}

		(cast(^mem.Allocator_Mode_Set)old_memory)^ = {
			.Alloc,
			.Alloc_Non_Zeroed,
			.Free,
			.Resize,
			.Resize_Non_Zeroed,
			.Query_Features,
			.Query_Info,
		}

		return nil, nil
	case .Query_Info:
		if old_memory == nil {
			return nil, .Invalid_Argument
		}

		info := cast(^mem.Allocator_Query_Info)old_memory

		if info.pointer == nil {
			return nil, .Invalid_Pointer
		}

		header := load_header(info.pointer)
		info.size = header.size
		info.alignment = header.alignment
		return nil, nil
	case .Free_All:
		return nil, .Mode_Not_Implemented
	case .Free:
		return nil, load_free(old_memory)
	case .Alloc:
		return load_alloc(source, size, alignment, true)
	case .Alloc_Non_Zeroed:
		return load_alloc(source, size, alignment, false)
	case .Resize:
		return load_resize(source, old_memory, old_size, size, alignment, true)
	case .Resize_Non_Zeroed:
		return load_resize(source, old_memory, old_size, size, alignment, false)
	}

	return nil, .Mode_Not_Implemented
}
