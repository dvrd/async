package owned

import "core:mem"

Release_Proc :: proc(storage: []u8, user_data: rawptr)

Chunk :: struct {
	data: []u8,
	storage: []u8,
	allocator: mem.Allocator,
	release: Release_Proc,
	user_data: rawptr,
}

Owned_Error :: enum { None, Invalid_Input, Limit_Exceeded }
Error :: union #shared_nil { Owned_Error, mem.Allocator_Error }

valid :: proc(chunk: ^Chunk) -> bool {
	if chunk == nil { return false }
	if len(chunk.data) < 0 || len(chunk.storage) < 0 { return false }

	custom := chunk.release != nil
	allocated := chunk.allocator.procedure != nil

	if custom == allocated { return false }
	if len(chunk.storage) > 0 && raw_data(chunk.storage) == nil { return false }
	if len(chunk.data) == 0 { return true }

	storage := uintptr(raw_data(chunk.storage))
	data := uintptr(raw_data(chunk.data))

	if data < storage { return false }

	offset := data - storage

	if offset > uintptr(len(chunk.storage)) { return false }

	return uintptr(len(chunk.data)) <= uintptr(len(chunk.storage)) - offset
}

allocate :: proc(size: int, allocator := context.allocator) -> (chunk: Chunk, error: Error) {
	if size < 0 || allocator.procedure == nil {return {}, .Invalid_Input}
	data, allocation_error := make([]u8, size, allocator)

	if allocation_error != nil {return {}, allocation_error}
	if size > 0 && raw_data(data) == nil {return {}, .Out_Of_Memory}
	return { data = data, storage = data, allocator = allocator }, {}
}

copy_bounded :: proc(
	data: []u8,
	limit: int,
	allocator := context.allocator,
) -> (chunk: Chunk, error: Error) {
	if limit < 0 {return {}, .Invalid_Input}
	if len(data) > limit {return {}, .Limit_Exceeded}
	chunk, error = allocate(len(data), allocator)
	if error != nil { return }

	copy(chunk.data, data)
	return
}

take_slice :: proc(source: ^[]u8, allocator := context.allocator) -> (chunk: Chunk, error: Error) {
	if source == nil || allocator.procedure == nil {return {}, .Invalid_Input}
	if len(source^) < 0 {return {}, .Invalid_Input}
	if len(source^) > 0 && raw_data(source^) == nil {return {}, .Invalid_Input}
	chunk = { data = source^, storage = source^, allocator = allocator }
	source^ = nil
	return
}

take_dynamic :: proc(source: ^[dynamic]u8) -> (chunk: Chunk, error: Error) {
	if source == nil {return {}, .Invalid_Input}
	if source.allocator.procedure == nil { return {}, .Invalid_Input }
	if len(source^) < 0 { return {}, .Invalid_Input }
	if cap(source^) < 0 { return {}, .Invalid_Input }
	if len(source^) > cap(source^) { return {}, .Invalid_Input }
	if (cap(source^) > 0 && raw_data(source^) == nil) { return {}, .Invalid_Input }

	chunk = {
		data=source^[:],
		storage=(raw_data(source^))[:cap(source^)],
		allocator=source.allocator,
	}

	source^ = {}
	return
}

take_custom :: proc(
	source: ^[]u8,
	payload_length: int,
	release: Release_Proc,
	user_data: rawptr,
) -> (chunk: Chunk, error: Error) {
	if source == nil || release == nil || payload_length < 0 {return {}, .Invalid_Input}
	if payload_length > len(source^) || (len(source^) > 0 && raw_data(source^) == nil) {
		return {}, .Invalid_Input
	}

	chunk = {
		data = source^[:payload_length],
		storage = source^,
		release = release,
		user_data = user_data,
	}

	source^ = nil
	return
}

move :: proc(destination, source: ^Chunk) -> bool {
	if destination == nil { return false }
	if source == nil { return false }
	if destination == source { return false }
	if (destination.release != nil || destination.allocator.procedure != nil) { return false }
	if !valid(source) { return false }

	destination^ = source^
	source^ = {}
	return true
}

destroy :: proc(chunk: ^Chunk) {
	if chunk == nil { return }

	old := chunk^
	chunk^ = {}
	if old.release != nil {
		old.release(old.storage, old.user_data)
	} else if old.allocator.procedure != nil {
		delete(old.storage, old.allocator)
	}
}
