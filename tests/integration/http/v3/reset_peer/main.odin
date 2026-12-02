package main

import "core:crypto"
import "core:crypto/hmac"
import "core:fmt"
import "core:net"
import "core:os"
import "core:strconv"
import "core:time"

// How long the peer waits for the stateless reset.
RESET_PEER_ANSWER_WAIT :: 20 * time.Second

main :: proc() {
	assert(len(os.args) == 3)
	port, valid := strconv.parse_uint(os.args[1])
	assert(valid && port > 0 && port <= 65535)
	hex := os.args[2]
	assert(len(hex) == 32)
	cid: [16]u8

	for &value, i in cid {
		parsed, ok := strconv.parse_uint(hex[2 * i:2 * i + 2], 16)
		assert(ok)
		value = u8(parsed)
	}

	key: [32]u8

	for &value, i in key {
		value = u8(i + 1)
	}

	message: [128]u8
	prefix := "odin.quic.v1.stateless-reset\x00"
	copy(message[:], transmute([]u8)prefix)
	message[len(prefix)] = u8(len(cid))
	copy(message[len(prefix) + 1:], cid[:])
	digest: [32]u8
	hmac.sum(.SHA256, digest[:], message[:len(prefix) + 1 + len(cid)], key[:])
	socket, made := net.make_unbound_udp_socket(.IP4)
	assert(made == nil)
	defer net.close(socket)
	// A hang guard, not a latency bound: the listener answers on a thread of
	// the test process, which a loaded host may hold back for seconds.
	first_timeout := net.set_option(socket, .Receive_Timeout, RESET_PEER_ANSWER_WAIT)
	assert(first_timeout == nil)
	trigger: [100]u8
	trigger[0] = 0x40
	copy(trigger[1:], cid[:])

	for i in 0 ..< 83 {
		trigger[17 + i] = u8(i)
	}

	target := net.Endpoint{net.IP4_Loopback, int(port)}
	sent, send_error := net.send_udp(socket, trigger[:], target)
	assert(send_error == .None && sent == len(trigger))
	response: [4096]u8
	count, _, received := net.recv_udp(socket, response[:])
	assert(received == .None && count >= 21 && count <= 43 && count < len(trigger))
	assert(response[0] & 0xc0 == 0x40)
	assert(crypto.compare_constant_time(response[count - 16:count], digest[:16]) == 1)
	guard_timeout := net.set_option(socket, .Receive_Timeout, 120 * time.Millisecond)
	assert(guard_timeout == nil)

	for invalid in 0 ..< 2 {
		packet := response[:21]

		if invalid == 1 {
			trigger[0] = 0xc0
			packet = trigger[:]
		}

		n, error := net.send_udp(socket, packet, target)
		assert(error == .None && n == len(packet))
		_, _, cause := net.recv_udp(socket, response[:])
		assert(cause == .Timeout || cause == .Would_Block)
	}

	fmt.println(`{"validated":true,"strictly_smaller":true,"loop_guard":true}`)
}
