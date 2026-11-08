#+feature using-stmt
package async

import "core:net"

// Probe without importing the optional callback adapter. Older cores may keep
// ordinary runtime TCP usable while lacking the net callback/Executor contract.
callback_transport_supported :: proc() -> bool {
	using net
	when #defined(Async_Connection) && #defined(Async_Executor) &&
	     #defined(Async_Operation) && #defined(Async_Result) &&
	     #defined(async_read) && #defined(async_write) &&
	     #defined(async_cancel) && #defined(async_close) {
		return true
	} else {
		return false
	}
}
