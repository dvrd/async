#+build linux
package dead_line

import "core:net"
import linux "core:sys/linux"

Step :: struct {
	code:                  Step_Code,
	jump_true, jump_false: u8,
	value:                 u32,
}

Step_Code :: enum u16 {
	Return                = 0x06,
	Copy_To_Index         = 0x07,
	Jump_If_Above_Index   = 0x2d,
	Load_Octet            = 0x30,
	Jump_If_Any_Bit       = 0x45,
	Keep_Bits             = 0x54,
	Shift_Right           = 0x74,
	Load_Length           = 0x80,
}

Program :: struct {
	count: u16,
	steps: [^]Step,
}

HEADER_LENGTH_AT :: 12
HEADER_LENGTH_BITS :: 0xf0
FLAGS_AT :: 13
FLAGS_FIN_SYN_RESET :: 0x07

begin :: proc(socket: net.TCP_Socket) {
	only_confirmations_pass := [?]Step {
		{code = .Load_Octet, value = HEADER_LENGTH_AT},
		{code = .Keep_Bits, value = HEADER_LENGTH_BITS},
		{code = .Shift_Right, value = 2},
		{code = .Copy_To_Index},
		{code = .Load_Length},
		{code = .Jump_If_Above_Index, jump_true = 3},
		{code = .Load_Octet, value = FLAGS_AT},
		{code = .Jump_If_Any_Bit, value = FLAGS_FIN_SYN_RESET, jump_true = 1},
		{code = .Return, value = max(u32)},
		{code = .Return, value = 0},
	}
	program := Program{len(only_confirmations_pass), raw_data(only_confirmations_pass[:])}
	error := linux.setsockopt(linux.Fd(socket), linux.SOL_SOCKET, .ATTACH_FILTER, &program)
	assert(error == nil)
}

end :: proc(socket: net.TCP_Socket) {
	unused: i32
	error := linux.setsockopt(linux.Fd(socket), linux.SOL_SOCKET, .DETACH_FILTER, &unused)
	assert(error == nil)
}
