package tls

import "base:runtime"
import "core:bytes"
import "core:crypto/x509"
import "core:encoding/pem"
import "core:io"
import "core:mem"
import "core:os"
import "core:slice"
import "core:strings"
import "core:sync"

MAX_ROOT_CERTIFICATES :: 512
MAX_ROOT_BUNDLE_SIZE :: 4 << 20

Cert_Pool :: struct {
	certificates: [MAX_ROOT_CERTIFICATES]x509.Certificate,
	roots:        [MAX_ROOT_CERTIFICATES]^x509.Certificate,
	blocks:       [MAX_ROOT_CERTIFICATES]^pem.Block,
	owned:        [MAX_ROOT_CERTIFICATES][]u8,
	count:        int,
	allocator:    mem.Allocator,
}

cert_pool_destroy :: proc(pool: ^Cert_Pool) {
	if pool == nil do return

	for i in 0 ..< pool.count {
		x509.destroy(&pool.certificates[i], pool.allocator)
		if pool.blocks[i] != nil {
			pem.block_delete(pool.blocks[i])
		}

		if pool.owned[i] != nil {
			delete(pool.owned[i], pool.allocator)
		}
	}

	pool^ = {}
}

cert_pool_add_der :: proc(
	pool: ^Cert_Pool,
	der: []u8,
	allocator := context.allocator,
) -> Error {
	if pool == nil {
		return .Invalid_State
	}

	if pool.count == MAX_ROOT_CERTIFICATES {
		return .Certificate_Limit
	}

	if len(der) == 0 || len(der) > (1 << 16) {
		return .Invalid_Certificate
	}

	alloc := pool.allocator

	if alloc.procedure == nil do alloc = allocator
	owned, allocation_err := make([]u8, len(der), alloc)

	if allocation_err != nil {
		return allocation_err
	}

	copy(owned, der)
	cert, parse_err := x509.parse(owned, alloc)

	if parse_err != .None {
		delete(owned, alloc)
		if pool.count == 0 do pool.allocator = {}
		return parse_err
	}

	if pool.allocator.procedure == nil do pool.allocator = alloc
	i := pool.count
	pool.certificates[i] = cert
	pool.roots[i] = &pool.certificates[i]
	pool.owned[i] = owned
	pool.count += 1
	return {}
}

engine_cert_pool_parse :: proc(
	pool: ^Cert_Pool,
	data: []u8,
	allocator := context.allocator,
) -> (
	added: bool,
	failure: Error,
) {
	if pool == nil {
		return false, .Invalid_State
	}

	if pool.allocator.procedure != nil && pool.allocator != allocator {
		return false, .Invalid_State
	}

	if len(data) > MAX_ROOT_BUNDLE_SIZE {
		return false, .Bundle_Oversized
	}

	start := pool.count
	fresh := pool.allocator.procedure == nil
	pool.allocator = allocator
	success := false
	defer if !success {
		for i in start ..< pool.count {
			x509.destroy(&pool.certificates[i], pool.allocator)
			pem.block_delete(pool.blocks[i])
			pool.certificates[i], pool.roots[i], pool.blocks[i] = {}, nil, nil
		}

		pool.count = start
		if fresh {
			pool.allocator = {}
		}
	}

	rest := data

	for len(rest) > 0 {
		block, remaining, err := pem.decode(rest, allocator)

		if err != nil {
			return false, err
		}

		if block == nil do break

		rest = remaining
		if block.label != "CERTIFICATE" {
			pem.block_delete(block)
			continue
		}

		if pool.count == MAX_ROOT_CERTIFICATES {
			pem.block_delete(block)
			return false, .Certificate_Limit
		}

		cert, parse_err := x509.parse(pem.block_bytes(block), allocator)

		if parse_err != .None {
			pem.block_delete(block)
			return false, parse_err
		}

		i := pool.count
		pool.certificates[i] = cert
		pool.roots[i] = &pool.certificates[i]
		pool.blocks[i] = block
		pool.count += 1
	}

	if pool.count == start do return false, nil

	success = true
	return true, nil
}

engine_cert_pool_load_file :: proc(
	pool: ^Cert_Pool,
	path: string,
) -> (added: bool, failure: Error) {
	if pool == nil {
		return false, .Invalid_State
	}

	data, read_err := root_bundle_read(path)

	if read_err != nil do return false, read_err
	defer delete(data)
	allocator := pool.allocator

	if allocator.procedure == nil do allocator = context.allocator
	return engine_cert_pool_parse(pool, data, allocator)
}

root_bundle_read :: proc(path: string) -> (data: []u8, failure: Error) {
	file, open_err := os.open(path)

	if open_err != nil {
		return nil, open_err
	}

	defer os.close(file)
	buffer, allocation_err := make([]u8, MAX_ROOT_BUNDLE_SIZE + 1)

	if allocation_err != nil {
		return nil, allocation_err
	}

	used := 0

	for used < len(buffer) {
		n, err := os.read(file, buffer[used:])
		used += n
		if !slice.contains([]type_of(err){ nil, io.Error.EOF }, err) {
			delete(buffer)
			return nil, err
		}

		if n == 0 || err == io.Error.EOF do break
	}

	if used > MAX_ROOT_BUNDLE_SIZE {
		delete(buffer)
		return nil, .Bundle_Oversized
	}

	return buffer[:used], {}
}

cert_pool_der :: proc(pool: ^Cert_Pool, i: int) -> []u8 {
	if pool.blocks[i] != nil do return pem.block_bytes(pool.blocks[i])
	return pool.owned[i]
}

cert_pool_append_tolerant :: proc(
	pool: ^Cert_Pool,
	data: []u8,
	allocator := context.allocator,
) -> (
	added: int,
	skipped: int,
	failure: Error,
) {
	if pool == nil do return 0, 0, .Invalid_State
	if pool.allocator.procedure == nil do pool.allocator = allocator
	defer if pool.count == 0 do pool.allocator = {}
	alloc := pool.allocator

	begin := transmute([]u8)string("-----BEGIN ")
	rest := data

	for len(rest) > 0 {
		block, remaining, err := pem.decode(rest, alloc)

		if err != nil {
			if allocation, is_allocation := err.(runtime.Allocator_Error); is_allocation {
				return added, skipped, allocation
			}

			at := bytes.index(rest, begin)

			if at < 0 do break
			skipped += 1
			rest = rest[at + len(begin):]
			continue
		}

		if block == nil do break

		rest = remaining
		if block.label != "CERTIFICATE" {
			pem.block_delete(block)
			continue
		}

		der := pem.block_bytes(block)
		duplicate := false

		for i in 0 ..< pool.count {
			if bytes.equal(cert_pool_der(pool, i), der) {
				duplicate = true
				break
			}
		}

		if duplicate {
			pem.block_delete(block)
			continue
		}

		if pool.count == MAX_ROOT_CERTIFICATES {
			pem.block_delete(block)
			skipped += 1
			continue
		}

		cert, parse_err := x509.parse(der, alloc)

		if parse_err != .None {
			pem.block_delete(block)
			skipped += 1
			continue
		}

		i := pool.count
		pool.certificates[i] = cert
		pool.roots[i] = &pool.certificates[i]
		pool.blocks[i] = block
		pool.count += 1
		added += 1
	}

	return added, skipped, {}
}

engine_cert_pool_load_system :: proc(pool: ^Cert_Pool) -> (added: bool, failure: Error) {
	failure, _ = cert_pool_load_system_counted(pool)
	return failure == nil && pool != nil && pool.count > 0, failure
}

cert_pool_load_system_counted :: proc(pool: ^Cert_Pool) -> (failure: Error, skipped: int) {
	if pool == nil || pool.count != 0 || pool.allocator.procedure != nil {
		return .Invalid_State, 0
	}

	when ODIN_OS == .Darwin {
		loaded := cert_pool_load_darwin(pool)

		if loaded == nil && pool.count > 0 {
			return {}, 0
		}

		_, unread := loaded.(os.Error)

		if loaded != nil && !unread {
			return loaded, 0
		}

		if pool.count > 0 {
			return {}, 0
		}

		return cert_pool_load_system_files(pool)
	} else {
		cert_file, _ := os.lookup_env_alloc("SSL_CERT_FILE", context.allocator)
		defer delete(cert_file)
		cert_dir, _ := os.lookup_env_alloc("SSL_CERT_DIR", context.allocator)
		defer delete(cert_dir)
		return cert_pool_load_system_files(pool, cert_file, cert_dir)
	}
}

cert_pool_load_system_files :: proc(
	pool: ^Cert_Pool,
	cert_file := "",
	cert_dir := "",
) -> (
	failure: Error,
	skipped: int,
) {
	if pool == nil || pool.count != 0 || pool.allocator.procedure != nil {
		return .Invalid_State, 0
	}

	paths := [?]string {
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/ssl/cert.pem",
		"/etc/pki/tls/certs/ca-bundle.crt",
		"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	}

	last: Error
	read_any := false

	if len(cert_file) > 0 {
		_, file_skipped, err := cert_pool_append_file(pool, cert_file, &last, &read_any)
		skipped += file_skipped
		if err != nil {
			cert_pool_destroy(pool)
			return err, skipped
		}

	} else {
		for path in paths {
			added, file_skipped, err := cert_pool_append_file(pool, path, &last, &read_any)
			skipped += file_skipped
			if err != nil {
				cert_pool_destroy(pool)
				return err, skipped
			}

			if added > 0 do break
		}
	}

	dirs := cert_dir

	for dir in strings.split_iterator(&dirs, ":") {
		if len(dir) == 0 do continue
		entries, dir_err := os.read_all_directory_by_path(dir, context.allocator)

		if dir_err != nil {
			last = dir_err
			continue
		}

		defer os.file_info_slice_delete(entries, context.allocator)
		slice.sort_by(entries, proc(a, b: os.File_Info) -> bool { return a.name < b.name })
		for entry in entries {
			if entry.type == .Directory || !root_file_name_admitted(entry.name) do continue
			_, file_skipped, err := cert_pool_append_file(pool, entry.fullpath, &last, &read_any)
			skipped += file_skipped
			if err != nil {
				cert_pool_destroy(pool)
				return err, skipped
			}
		}
	}

	if pool.count > 0 || read_any do return {}, skipped
	return last, skipped
}

System_Roots_Cache :: struct {
	ready:    bool,
	lock:     sync.Mutex,
	pool:     Cert_Pool,
	skipped:  int,
	attempts: int,
	loads:    int,
}

system_roots_cache: System_Roots_Cache

system_roots_cache_get :: proc(
	cache: ^System_Roots_Cache,
	load: proc(pool: ^Cert_Pool) -> (Error, int) = cert_pool_load_system_counted,
) -> ^Cert_Pool {
	if sync.atomic_load_explicit(&cache.ready, .Acquire) do return &cache.pool
	sync.mutex_lock(&cache.lock)
	defer sync.mutex_unlock(&cache.lock)
	if sync.atomic_load_explicit(&cache.ready, .Relaxed) do return &cache.pool

	context.allocator = runtime.heap_allocator()
	cache.attempts += 1
	failure, skipped := load(&cache.pool)

	if failure != nil || cache.pool.count == 0 {
		cert_pool_destroy(&cache.pool)
		return nil
	}

	cache.skipped = skipped
	cache.loads += 1
	sync.atomic_store_explicit(&cache.ready, true, .Release)
	return &cache.pool
}

root_file_name_admitted :: proc(name: string) -> bool {
	if strings.has_suffix(name, ".pem") || strings.has_suffix(name, ".crt") do return true
	if len(name) < 10 || name[8] != '.' do return false
	for c in name[:8] {
		switch c {
		case '0' ..= '9', 'a' ..= 'f', 'A' ..= 'F':
		case:
			return false
		}
	}

	for c in name[9:] {
		if c < '0' || c > '9' do return false
	}

	return true
}

cert_pool_append_file :: proc(
	pool: ^Cert_Pool,
	path: string,
	last: ^Error,
	read_any: ^bool,
) -> (
	added: int,
	skipped: int,
	failure: Error,
) {
	data, read_err := root_bundle_read(path)

	if read_err != nil {
		if read_err == .Bundle_Oversized do skipped = 1
		last^ = read_err
		return
	}

	defer delete(data)
	read_any^ = true
	return cert_pool_append_tolerant(pool, data)
}

@(require_results)
cert_pool_parse :: proc(
	pool: ^Cert_Pool,
	data: []u8,
	allocator := context.allocator,
) -> (added: bool, failure: Error) {
	added, failure = engine_cert_pool_parse(pool, data, allocator)
	return added, root_error(failure)
}

@(require_results)
cert_pool_load_file :: proc(pool: ^Cert_Pool, path: string) -> (added: bool, failure: Error) {
	added, failure = engine_cert_pool_load_file(pool, path)
	return added, root_error(failure)
}

@(require_results)
cert_pool_load_system :: proc(pool: ^Cert_Pool) -> (added: bool, failure: Error) {
	added, failure = engine_cert_pool_load_system(pool)
	return added, root_error(failure)
}

@(require_results)
root_error :: proc(failure: Error) -> Error {
	if _, allocation := failure.(runtime.Allocator_Error); allocation {
		return failure
	}

	#partial switch _ in failure {
	case os.Error, pem.Error, x509.Error:
		return failure
	}

	switch failure {
	case nil:
		return nil
	case .Invalid_State:
		return General_Error.Invalid_State
	case .Bundle_Oversized, .Certificate_Limit:
		return General_Error.Limit_Exceeded
	}

	return General_Error.Invalid_Trust_Roots
}
