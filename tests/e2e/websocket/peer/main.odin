package main

import "core:bytes"
import "core:crypto"
import "core:crypto/legacy/sha1"
import "core:encoding/base64"
import "core:fmt"
import "core:net"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:time"

send_all :: proc(socket: net.TCP_Socket, data: []u8) {
	for offset := 0; offset < len(data); {
		n, error := net.send_tcp(socket, data[offset:])
		assert(error == nil && n > 0)
		offset += n
	}
}

receive :: proc(socket: net.TCP_Socket, buffer: []u8, used: ^int) {
	assert(used^ < len(buffer))
	n, error := net.recv_tcp(socket, buffer[used^:])
	assert(error == nil && n > 0)
	used^ += n
}

main :: proc() {
	assert(len(os.args) == 3 && os.args[1] == "127.0.0.1")
	port, valid := strconv.parse_uint(os.args[2])
	assert(valid && port > 0 && port <= 65535)
	socket, error := net.dial_tcp({net.IP4_Loopback, int(port)})
	assert(error == nil)
	defer net.close(socket)
	read_timeout := net.set_option(socket, .Receive_Timeout, 5 * time.Second)
	write_timeout := net.set_option(socket, .Send_Timeout, 5 * time.Second)
	assert(read_timeout == nil && write_timeout == nil)
	nonce: [16]u8
	crypto.rand_bytes(nonce[:])
	key_buffer: [24]u8
	key_data, encoded := base64.encode_into_buf(key_buffer[:], nonce[:])
	assert(encoded == nil)
	key := string(key_data)
	request: [1024]u8
	request_format ::
		"GET /peer HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n" +
		"Upgrade: websocket\r\nConnection: Upgrade\r\n" +
		"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n"
	head := fmt.bprintf(request[:], request_format, port, key)
	send_all(socket, transmute([]u8)head)
	wire: [4096]u8
	used := 0
	split := -1

	for split < 0 {
		receive(socket, wire[:], &used)
		split = bytes.index(wire[:used], []u8{'\r', '\n', '\r', '\n'})
	}

	digest: [20]u8
	hash: sha1.Context
	sha1.init(&hash)
	sha1.update(&hash, transmute([]u8)key)
	sha1.update(&hash, transmute([]u8)string("258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	sha1.final(&hash, digest[:])
	accepted: [28]u8
	accepted_data, encode_error := base64.encode_into_buf(accepted[:], digest[:])
	assert(encode_error == nil)
	text := string(wire[:split])
	assert(strings.has_prefix(text, "HTTP/1.1 101 "))
	assert(strings.contains(text, fmt.tprintf("Sec-WebSocket-Accept: %s", accepted_data)))
	mask: [4]u8
	crypto.rand_bytes(mask[:])
	frame: [10]u8
	frame[0] = 0x81
	frame[1] = 0x84
	copy(frame[2:6], mask[:])
	payload := []u8{'p', 'i', 'n', 'g'}

	for value, i in payload {
		frame[6 + i] = value ~ mask[i]
	}

	send_all(socket, frame[:])
	offset := split + 4
	copy(wire[:], wire[offset:used])
	used -= offset

	for used < 2 {
		receive(socket, wire[:], &used)
	}

	assert(wire[0] & 0x8f == 0x81 && wire[1] & 0x80 == 0)
	length := int(wire[1] & 0x7f)
	assert(length < 126)

	for used < 2 + length {
		receive(socket, wire[:], &used)
	}

	assert(string(wire[2:2 + length]) == "ping")
	fmt.print("okami-ws-peer")
}
