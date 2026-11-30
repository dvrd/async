package http3

import "core:testing"

handshake_admit_no :: proc(_: rawptr) -> bool {
	return false
}

handshake_admit_yes :: proc(_: rawptr) -> bool {
	return true
}

handshake_release_count :: proc(user: rawptr) {
	if n := cast(^int)user; n != nil {
		n^ += 1
	}
}

// A listener with no hook admits and reserves nothing. A hook that refuses
// reserves nothing. A hook that allows sets the reservation.
@(test)
listener_handshake_admit_is_optional :: proc(t: ^testing.T) {
	s: Listener
	reserved := false
	testing.expect(t, listener_may_admit(&s, &reserved), "no hook admits")
	testing.expect(t, !reserved, "no hook reserves nothing")
	s.config.handshake_admit = handshake_admit_no
	testing.expect(t, !listener_may_admit(&s, &reserved), "a refusing hook")
	testing.expect(t, !reserved, "a refusal reserves nothing")
	s.config.handshake_admit = handshake_admit_yes
	testing.expect(t, listener_may_admit(&s, &reserved), "an allowing hook")
	testing.expect(t, reserved, "an allowance reserves")
}

// Closing a connection, and completing its handshake, each give the
// reservation back once.
@(test)
live_close_releases_a_handshake_once :: proc(t: ^testing.T) {
	calls := 0
	state := new(Live)
	defer free(state)
	state.handshake_held = true
	state.config.handshake_release = handshake_release_count
	state.config.handshake_user = &calls
	live_handshake_release(state)
	testing.expect_value(t, calls, 1)
	live_handshake_release(state)
	testing.expect_value(t, calls, 1)

	state.handshake_held = true
	live_close(state)
	testing.expect_value(t, calls, 2)
	live_close(state)
	testing.expect_value(t, calls, 2)
}
