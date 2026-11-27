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
@(private)
MAX_ROOT_BUNDLE_SIZE :: 4 << 20

@(private)
Root_Error_Kind :: enum {
	None,
	Invalid_State,
	Read_Failed,
	Bundle_Oversized,
	Invalid_PEM,
	Invalid_Certificate,
	No_Certificates,
	Certificate_Limit,
	Allocation_Failed,
}
@(private)
Root_Error :: struct {
	kind:        Root_Error_Kind,
	io:          os.Error,
	certificate: x509.Error,
	pem:         pem.Error,
	allocation:  mem.Allocator_Error,
}

// Keep the pool at a stable address while TLS Config.root_cas refers to it.
// Certificates borrow DER owned by the PEM blocks. Destroy after all clients.
Root_Pool :: struct {
	certificates: [MAX_ROOT_CERTIFICATES]x509.Certificate,
	roots:        [MAX_ROOT_CERTIFICATES]^x509.Certificate,
	blocks:       [MAX_ROOT_CERTIFICATES]^pem.Block,
	// DER copies for roots that did not arrive as PEM. Nil for PEM entries.
	owned:        [MAX_ROOT_CERTIFICATES][]u8,
	count:        int,
	allocator:    mem.Allocator,
}

root_pool_destroy :: proc(pool: ^Root_Pool) {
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

// Copies one DER certificate into the pool. Unparseable inputs are refused
// without disturbing certificates already admitted.
@(private)
root_pool_add_der :: proc(
	pool: ^Root_Pool,
	der: []u8,
	allocator := context.allocator,
) -> Root_Error {
	if pool == nil {
		return {kind = .Invalid_State}
	}
	if pool.count == MAX_ROOT_CERTIFICATES {
		return {kind = .Certificate_Limit}
	}
	if len(der) == 0 || len(der) > (1 << 16) {
		return {kind = .Invalid_Certificate}
	}
	alloc := pool.allocator
	if alloc.procedure == nil do alloc = allocator
	owned, allocation_err := make([]u8, len(der), alloc)
	if allocation_err != nil {
		return {kind = .Allocation_Failed, allocation = allocation_err}
	}
	copy(owned, der)
	cert, parse_err := x509.parse(owned, alloc)
	if parse_err != .None {
		delete(owned, alloc)
		if pool.count == 0 do pool.allocator = {}
		return {kind = .Invalid_Certificate, certificate = parse_err}
	}
	if pool.allocator.procedure == nil do pool.allocator = alloc
	i := pool.count
	pool.certificates[i] = cert
	pool.roots[i] = &pool.certificates[i]
	pool.owned[i] = owned
	pool.count += 1
	return {}
}

@(private)
engine_root_pool_parse :: proc(
	pool: ^Root_Pool,
	data: []u8,
	allocator := context.allocator,
) -> Root_Error {
	if pool == nil || pool.allocator.procedure != nil {
		return {kind = .Invalid_State}
	}

	if len(data) > MAX_ROOT_BUNDLE_SIZE {
		return {kind = .Bundle_Oversized}
	}

	pool.allocator = allocator
	success := false
	defer if !success do root_pool_destroy(pool)

	rest := data
	for len(rest) > 0 {
		block, remaining, err := pem.decode(rest, allocator)
		if err != nil {
			return {kind = .Invalid_PEM, pem = err}
		}

		if block == nil do break

		rest = remaining
		if block.label != "CERTIFICATE" {
			pem.block_delete(block)
			continue
		}

		if pool.count == MAX_ROOT_CERTIFICATES {
			pem.block_delete(block)
			return {kind = .Certificate_Limit}
		}

		cert, parse_err := x509.parse(pem.block_bytes(block), allocator)
		if parse_err != .None {
			pem.block_delete(block)
			return {kind = .Invalid_Certificate, certificate = parse_err}
		}

		i := pool.count
		pool.certificates[i] = cert
		pool.roots[i] = &pool.certificates[i]
		pool.blocks[i] = block
		pool.count += 1
	}
	if pool.count == 0 do return {kind = .No_Certificates}

	success = true
	return {}
}

@(private)
engine_root_pool_load_file :: proc(pool: ^Root_Pool, path: string) -> Root_Error {
	if pool == nil || pool.allocator.procedure != nil {
		return {kind = .Invalid_State}
	}
	data, read_err := root_bundle_read(path)
	if read_err.kind != .None do return read_err
	defer delete(data)
	return engine_root_pool_parse(pool, data)
}

// Reads one bundle of at most MAX_ROOT_BUNDLE_SIZE bytes with context.allocator.
@(private)
root_bundle_read :: proc(path: string) -> (data: []u8, failure: Root_Error) {
	file, open_err := os.open(path)
	if open_err != nil {
		return nil, {kind = .Read_Failed, io = open_err}
	}

	defer os.close(file)
	buffer, allocation_err := make([]u8, MAX_ROOT_BUNDLE_SIZE + 1)
	if allocation_err != nil {
		return nil, {kind = .Allocation_Failed, allocation = allocation_err}
	}

	used := 0
	for used < len(buffer) {
		n, err := os.read(file, buffer[used:])
		used += n
		if !slice.contains([]type_of(err){nil, io.Error.EOF}, err) {
			delete(buffer)
			return nil, {kind = .Read_Failed, io = err}
		}

		if n == 0 || err == io.Error.EOF do break
	}
	if used > MAX_ROOT_BUNDLE_SIZE {
		delete(buffer)
		return nil, {kind = .Bundle_Oversized}
	}
	return buffer[:used], {}
}

// The DER bytes of the pool's certificate i.
@(private)
root_pool_der :: proc(pool: ^Root_Pool, i: int) -> []u8 {
	if pool.blocks[i] != nil do return pem.block_bytes(pool.blocks[i])
	return pool.owned[i]
}

// Appends the certificates of a PEM bundle of the system store. Unlike
// engine_root_pool_parse, which refuses an application's bundle whole, a
// block that is not valid PEM, a certificate this parser cannot read, or a
// certificate past MAX_ROOT_CERTIFICATES is skipped and counted, and the
// others are kept: a distribution bundle with one odd entry must not leave
// the process without roots. A certificate already in the pool (the same
// DER) is dropped without being counted, so two files that hold the same
// certificates do not fill the pool twice. Only an allocation failure is an
// error; the certificates admitted before it stay in the pool.
@(private)
root_pool_append_tolerant :: proc(
	pool: ^Root_Pool,
	data: []u8,
	allocator := context.allocator,
) -> (
	added: int,
	skipped: int,
	failure: Root_Error,
) {
	if pool == nil do return 0, 0, {kind = .Invalid_State}
	if pool.allocator.procedure == nil do pool.allocator = allocator
	defer if pool.count == 0 do pool.allocator = {}
	alloc := pool.allocator

	begin := transmute([]u8)string("-----BEGIN ")
	rest := data
	for len(rest) > 0 {
		block, remaining, err := pem.decode(rest, alloc)
		if err != nil {
			if allocation, is_allocation := err.(runtime.Allocator_Error); is_allocation {
				return added, skipped, {kind = .Allocation_Failed, allocation = allocation}
			}
			// pem.decode gives no position on failure. Step past the BEGIN
			// line of the bad block and resume at the next one.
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
			if bytes.equal(root_pool_der(pool, i), der) {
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

// Uses the platform trust store, without shell commands or a bundled frozen
// CA list. An explicit application path can use load_file and is not merged
// with this store. Darwin reads Security.framework anchors; other systems
// read the conventional PEM bundle, or the SSL_CERT_FILE and SSL_CERT_DIR
// the environment names (root_pool_load_system_files).
// Verification is never disabled.
@(private)
engine_root_pool_load_system :: proc(pool: ^Root_Pool) -> Root_Error {
	failure, _ := root_pool_load_system_counted(pool)
	return failure
}

// engine_root_pool_load_system, also returning how many certificates of the
// store were skipped as unreadable.
@(private)
root_pool_load_system_counted :: proc(pool: ^Root_Pool) -> (failure: Root_Error, skipped: int) {
	if pool == nil || pool.count != 0 || pool.allocator.procedure != nil {
		return {kind = .Invalid_State}, 0
	}
	when ODIN_OS == .Darwin {
		loaded := root_pool_load_darwin(pool)
		if loaded.kind == .None && pool.count > 0 {
			return {}, 0
		}
		if loaded.kind != .None && loaded.kind != .No_Certificates && loaded.kind != .Read_Failed {
			return loaded, 0
		}
		if pool.count > 0 {
			return {}, 0
		}
		// As in Go's crypto/x509, SSL_CERT_FILE and SSL_CERT_DIR apply on
		// Unix only: on Darwin the keychain is the store and the bundle
		// paths only its fallback.
		return root_pool_load_system_files(pool)
	} else {
		cert_file, _ := os.lookup_env_alloc("SSL_CERT_FILE", context.allocator)
		defer delete(cert_file)
		cert_dir, _ := os.lookup_env_alloc("SSL_CERT_DIR", context.allocator)
		defer delete(cert_dir)
		return root_pool_load_system_files(pool, cert_file, cert_dir)
	}
}

// Loads the system store from files, as Go's crypto/x509 does on Unix:
// - cert_file (SSL_CERT_FILE) non-empty: that file replaces the bundle
//   paths. Empty: the first bundle path that holds a certificate.
// - cert_dir (SSL_CERT_DIR) non-empty: each directory it names, separated
//   by ':', adds its `*.pem`, `*.crt` and hash-named (`5ad8a5d6.0`) files in
//   name order, after the bundle. Empty: no directory is read. Go also reads
//   /etc/ssl/certs then, which on the common distributions repeats the
//   bundle.
// The caller passes the environment's values; tests pass their own. An
// entry that cannot be read is passed over, and a certificate that cannot be
// parsed is skipped and counted (root_pool_append_tolerant). The result is
// an error only when no certificate was admitted.
@(private)
root_pool_load_system_files :: proc(
	pool: ^Root_Pool,
	cert_file := "",
	cert_dir := "",
) -> (
	failure: Root_Error,
	skipped: int,
) {
	if pool == nil || pool.count != 0 || pool.allocator.procedure != nil {
		return {kind = .Invalid_State}, 0
	}
	paths := [?]string {
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/ssl/cert.pem",
		"/etc/pki/tls/certs/ca-bundle.crt",
		"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	}
	last: Root_Error = {
		kind = .Read_Failed,
	}
	read_any := false
	if len(cert_file) > 0 {
		_, file_skipped, err := root_pool_append_file(pool, cert_file, &last, &read_any)
		skipped += file_skipped
		if err.kind != .None {
			root_pool_destroy(pool)
			return err, skipped
		}
	} else {
		for path in paths {
			added, file_skipped, err := root_pool_append_file(pool, path, &last, &read_any)
			skipped += file_skipped
			if err.kind != .None {
				root_pool_destroy(pool)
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
			last = {kind = .Read_Failed, io = dir_err}
			continue
		}
		defer os.file_info_slice_delete(entries, context.allocator)
		slice.sort_by(entries, proc(a, b: os.File_Info) -> bool {return a.name < b.name})
		for entry in entries {
			if entry.type == .Directory || !root_file_name_admitted(entry.name) do continue
			_, file_skipped, err := root_pool_append_file(pool, entry.fullpath, &last, &read_any)
			skipped += file_skipped
			if err.kind != .None {
				root_pool_destroy(pool)
				return err, skipped
			}
		}
	}

	if pool.count > 0 do return {}, skipped
	if read_any do return {kind = .No_Certificates}, skipped
	return last, skipped
}

// The platform roots that every client connection without its own roots
// shares. Loaded on first use with the heap allocator and kept for the life
// of the process: never written after the load and never freed, so each
// connection only borrows it. A failed load is not kept; the next connection
// tries again. A change to the store on disk is seen after a restart, as
// with Go's SystemCertPool.
@(private)
System_Roots_Cache :: struct {
	ready:    bool,
	lock:     sync.Mutex,
	pool:     Root_Pool,
	// Certificates of the store left out as unreadable.
	skipped:  int,
	// Loads attempted and loads that succeeded, for tests.
	attempts: int,
	loads:    int,
}

@(private)
system_roots_cache: System_Roots_Cache

// The cached pool, loaded with load on first use; nil when that load fails.
// Once loaded this is one acquire load, with no lock on the connection path.
// The lock serializes first uses, so concurrent first use loads once.
@(private)
system_roots_cache_get :: proc(
	cache: ^System_Roots_Cache,
	load: proc(pool: ^Root_Pool) -> (Root_Error, int) = root_pool_load_system_counted,
) -> ^Root_Pool {
	if sync.atomic_load_explicit(&cache.ready, .Acquire) do return &cache.pool
	sync.mutex_lock(&cache.lock)
	defer sync.mutex_unlock(&cache.lock)
	if sync.atomic_load_explicit(&cache.ready, .Relaxed) do return &cache.pool

	context.allocator = runtime.heap_allocator()
	cache.attempts += 1
	failure, skipped := load(&cache.pool)
	if failure.kind != .None || cache.pool.count == 0 {
		root_pool_destroy(&cache.pool)
		return nil
	}
	cache.skipped = skipped
	cache.loads += 1
	sync.atomic_store_explicit(&cache.ready, true, .Release)
	return &cache.pool
}

// Whether a file of an SSL_CERT_DIR directory is read: `*.pem`, `*.crt`, or
// a subject hash link as c_rehash makes them (eight hex digits, '.', digits).
@(private)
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

// Reads path and appends its certificates. A file that cannot be read sets
// last; an oversized one also counts as skipped.
@(private)
root_pool_append_file :: proc(
	pool: ^Root_Pool,
	path: string,
	last: ^Root_Error,
	read_any: ^bool,
) -> (
	added: int,
	skipped: int,
	failure: Root_Error,
) {
	data, read_err := root_bundle_read(path)
	if read_err.kind != .None {
		if read_err.kind == .Bundle_Oversized do skipped = 1
		last^ = read_err
		return
	}
	defer delete(data)
	read_any^ = true
	return root_pool_append_tolerant(pool, data)
}

/*
Trust roots behind the package's `Error`.
*/

// root_pool_parse adds the certificates of a PEM bundle to the pool.
@(require_results)
root_pool_parse :: proc(pool: ^Root_Pool, data: []u8, allocator := context.allocator) -> Error {
	return root_error(engine_root_pool_parse(pool, data, allocator))
}

// root_pool_load_file adds the certificates of a PEM file to the pool.
@(require_results)
root_pool_load_file :: proc(pool: ^Root_Pool, path: string) -> Error {
	return root_error(engine_root_pool_load_file(pool, path))
}

// root_pool_load_system adds the trust roots of the operating system to the
// pool: Security.framework on Darwin; elsewhere the distribution's bundle,
// which SSL_CERT_FILE replaces and the directories of SSL_CERT_DIR
// (colon-separated) add to, as in Go. A certificate of the store that cannot
// be parsed is left out instead of failing the load.
@(require_results)
root_pool_load_system :: proc(pool: ^Root_Pool) -> Error {
	return root_error(engine_root_pool_load_system(pool))
}

@(private, require_results)
root_error :: proc(failure: Root_Error) -> Error {
	switch failure.kind {
	case .None:
		return nil
	case .Invalid_State:
		return General_Error.Invalid_State
	case .Allocation_Failed:
		if failure.allocation == .None {
			return runtime.Allocator_Error.Out_Of_Memory
		}
		return failure.allocation
	case .Bundle_Oversized, .Certificate_Limit:
		return General_Error.Limit_Exceeded
	case .Read_Failed, .Invalid_PEM, .Invalid_Certificate, .No_Certificates:
		return General_Error.Invalid_Trust_Roots
	}
	return General_Error.Invalid_Trust_Roots
}
