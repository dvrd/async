#+feature using-stmt
package async

import "core:net"

// Older cores silently omit empty sends/truncate receives. Keep TCP usable and
// report Unsupported for UDP until the native contract exists. Qualified
// #defined(import.member) examines the import declaration scope in the supported
// compiler; this one procedure uses an unqualified check in a narrowed namespace.
// Isolate that legacy using feature here, with no compiler changes or build flags.
udp_supported :: proc() -> bool {
	using net
	when #defined(UDP_DATAGRAM_BOUNDARIES_SUPPORTED) {
		return UDP_DATAGRAM_BOUNDARIES_SUPPORTED
	} else {
		return false
	}
}
