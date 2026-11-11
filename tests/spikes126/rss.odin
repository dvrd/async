#+build darwin
package spikes126

import "core:os"
import "core:sys/posix"
import darwin "core:sys/darwin"

Rss :: struct {
	resident, footprint: u64,
	ok:                  bool,
}

rss_now :: proc() -> Rss {
	info: darwin.rusage_info_v0
	if darwin.proc_pid_rusage(posix.pid_t(os.get_pid()), .V0, &info) != 0 {
		return {}
	}
	return {resident = info.ri_resident_size, footprint = info.ri_phys_footprint, ok = true}
}
