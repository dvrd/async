#+build darwin
package tls

import "core:log"
import "core:testing"

// root_pool_load_darwin fills only a fresh pool.
@(test)
darwin_roots_load_only_into_a_fresh_pool :: proc(t: ^testing.T) {
	testing.expect_value(t, root_pool_load_darwin(nil).kind, Root_Error_Kind.Invalid_State)

	pool := new(Root_Pool)
	defer free(pool)
	pool.count = 1
	testing.expect_value(t, root_pool_load_darwin(pool).kind, Root_Error_Kind.Invalid_State)
	pool.count = 0
	pool.allocator = context.allocator
	testing.expect_value(t, root_pool_load_darwin(pool).kind, Root_Error_Kind.Invalid_State)
	testing.expect_value(t, pool.count, 0)
}

@(test)
darwin_roots_consume_nothing_from_no_array :: proc(t: ^testing.T) {
	pool := new(Root_Pool)
	defer free(pool)
	testing.expect(t, !root_pool_consume_certificates(pool, nil))
	testing.expect_value(t, pool.count, 0)
}

// The system anchors (or the system root keychain) fill the pool with
// certificates the parser admits, at most MAX_ROOT_CERTIFICATES.
@(test)
darwin_roots_load_the_system_anchors :: proc(t: ^testing.T) {
	pool := new(Root_Pool)
	defer free(pool)
	defer root_pool_destroy(pool)

	loaded := root_pool_load_darwin(pool)
	if loaded.kind == .No_Certificates {
		testing.expect_value(t, pool.count, 0)
		log.info("Skipping: this system has no trust store")
		return
	}
	testing.expect_value(t, loaded.kind, Root_Error_Kind.None)
	testing.expect(t, pool.count > 0 && pool.count <= MAX_ROOT_CERTIFICATES)
	for i in 0 ..< pool.count {
		testing.expect(t, pool.roots[i] == &pool.certificates[i])
	}
}
