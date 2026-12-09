#+build !darwin
#+build !linux
#+build !freebsd
#+build !openbsd
#+build !netbsd
package async_runtime

import "core:net"
import "core:testing"
import "core:time"

@(test)
unsupported_backend_rejects_every_kernel_operation_without_state :: proc(t: ^testing.T) {
	r := Reactor {
		kernel  = -1,
		wake_fd = -1,
	}

	testing.expect_value(t, reactor_kernel_init(&r), Error(General_Error.Unsupported_Operation))
	testing.expect_value(t, reactor_kernel_attach(&r, net.TCP_Socket(0), 1), Error(General_Error.Unsupported_Operation))
	testing.expect_value(t, reactor_kernel_arm_write(&r, net.TCP_Socket(0), 1), Error(General_Error.Unsupported_Operation))
	reactor_kernel_detach(&r, net.TCP_Socket(0))
	testing.expect_value(t, reactor_kernel_interrupt(&r), Error(General_Error.Unsupported_Operation))
	events: [1]Ready_Event
	count, error := reactor_kernel_wait(&r, events[:], 0)
	testing.expect_value(t, count, 0)
	testing.expect_value(t, error, Error(General_Error.Unsupported_Operation))
	reactor_kernel_destroy(&r)
	testing.expect_value(t, r.kernel, i32(-1))
	testing.expect_value(t, r.wake_fd, i32(-1))
	sent, send_error := socket_send_once(net.TCP_Socket(0), {1})
	testing.expect_value(t, sent, 0)
	testing.expect_value(t, send_error, Error(General_Error.Unsupported_Operation))
	parts := [2][]u8{{}, {1}}
	sent, send_error = socket_send_parts_once(net.TCP_Socket(0), parts[:])
	testing.expect_value(t, sent, 0)
	testing.expect_value(t, send_error, Error(General_Error.Unsupported_Operation))
	state, probe_error := socket_probe_once(net.TCP_Socket(0))
	testing.expect_value(t, state, Stream_Probe.Invalid)
	testing.expect_value(t, probe_error, Error(General_Error.Unsupported_Operation))
	// No reactor, no descriptor to mark: the call succeeds without effect.
	testing.expect_value(t, set_close_on_exec(net.TCP_Socket(0)), nil)
}

// clock_tick reads time.tick_now's clock, and clock_wall time.now's: a
// reading of one falls between two readings of the other.
@(test)
clocks_read_the_clocks_of_core_time :: proc(t: ^testing.T) {
	before := time.tick_now()
	tick := clock_tick()
	after := time.tick_now()
	testing.expect(t, time.tick_diff(before, tick) >= 0)
	testing.expect(t, time.tick_diff(tick, after) >= 0)
	earlier := time.now()
	wall := clock_wall()
	later := time.now()
	testing.expect(t, time.diff(earlier, wall) >= 0)
	testing.expect(t, time.diff(wall, later) >= 0)
}
