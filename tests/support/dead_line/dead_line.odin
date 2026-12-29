#+build linux
package dead_line

import "core:net"
import linux "core:sys/linux"

IP_LEVEL :: 0
IP_LEAST_TIME_TO_LIVE :: 21
NOTHING_ARRIVES :: 255
EVERYTHING_ARRIVES :: 0

begin :: proc(socket: net.TCP_Socket) {
	least_time_to_live(socket, NOTHING_ARRIVES)
}

end :: proc(socket: net.TCP_Socket) {
	least_time_to_live(socket, EVERYTHING_ARRIVES)
}

least_time_to_live :: proc(socket: net.TCP_Socket, least: i32) {
	least := least
	error := linux.setsockopt_base(linux.Fd(socket), IP_LEVEL, IP_LEAST_TIME_TO_LIVE, &least)
	assert(error == nil)
}
