package e2e

import ws "shared:async/websocket"
import "core:fmt"
import "core:net"
import "core:os"
import "core:strings"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"

// The peer implements RFC 6455 directly with Core socket and crypto primitives.
// This side only calls the shipped upgrade and frame procedures.
Ws_Peer_Job :: struct {
	listener:   net.TCP_Socket,
	fields_ok:  bool,
	payload_ok: bool,
	sent_ok:    bool,
}

ws_peer_header :: proc(raw, name: string) -> string {
	rest := raw

	for line in strings.split_iterator(&rest, "\r\n") {
		colon := strings.index(line, ":")

		if colon <= 0 {
			continue
		}

		if strings.equal_fold(line[:colon], name) {
			return strings.trim_space(line[colon + 1:])
		}
	}

	return ""
}

ws_peer_serve :: proc(worker: ^thread.Thread) {
	job := cast(^Ws_Peer_Job)worker.data
	_ = net.set_option(job.listener, .Receive_Timeout, 6 * time.Second)
	client, _, accept_err := net.accept_tcp(job.listener)

	if accept_err != nil {
		return
	}

	defer net.close(client)
	_ = net.set_option(client, .Receive_Timeout, 4 * time.Second)
	_ = net.set_option(client, .Send_Timeout, 4 * time.Second)
	_ = net.set_option(client, .No_SIGPIPE_From_EPIPE, true)

	buf: [2048]u8
	filled := 0

	for !strings.contains(string(buf[:filled]), "\r\n\r\n") {
		if filled == len(buf) {
			return
		}

		n, recv_err := net.recv_tcp(client, buf[filled:])

		if recv_err != nil || n <= 0 {
			return
		}

		filled += n
	}

	head := string(buf[:strings.index(string(buf[:filled]), "\r\n\r\n")])
	key := ws_peer_header(head, "Sec-WebSocket-Key")
	version := ws_peer_header(head, "Sec-WebSocket-Version")
	upgrade := ws_peer_header(head, "Upgrade")
	connection := ws_peer_header(head, "Connection")
	job.fields_ok = ws.upgrade_request_fields_valid(key, version, upgrade, connection)

	if !job.fields_ok {
		return
	}

	accept := ws.upgrade_accept_encoded(key)
	prefix := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
	response: [160]u8
	written := copy(response[:], prefix)
	written += copy(response[written:], accept[:])
	written += copy(response[written:], "\r\n\r\n")
	sent := 0

	for sent < written {
		n, send_err := net.send_tcp(client, response[sent:written])

		if send_err != nil || n <= 0 {
			return
		}

		sent += n
	}

	frame: [64]u8
	got := 0
	header: ws.Frame_Header
	consumed := 0

	for {
		decoded, n, err := ws.frame_header_decode(frame[:got], true)

		if err == .Header_Incomplete {
			if got == len(frame) {
				return
			}

			got_n, recv_err := net.recv_tcp(client, frame[got:])

			if recv_err != nil || got_n <= 0 {
				return
			}

			got += got_n
			continue
		}

		if err != .None {
			return
		}

		header = decoded
		consumed = n
		break
	}

	need := consumed + int(header.payload_length)

	for got < need {
		if got == len(frame) || header.payload_length > 32 {
			return
		}

		n, recv_err := net.recv_tcp(client, frame[got:])

		if recv_err != nil || n <= 0 {
			return
		}

		got += n
	}

	plain: [32]u8
	payload_len := int(header.payload_length)
	copy(plain[:payload_len], frame[consumed:need])
	ws.mask_payload(plain[:payload_len], header.masking_key)
	job.payload_ok = header.fin && header.opcode == .Text && string(plain[:payload_len]) == "ping"

	if !job.payload_ok {
		return
	}

	wire: [64]u8
	echo_n, echo_err := ws.frame_encode(wire[:], true, .Text, plain[:payload_len], {}, false)

	if echo_err != .None {
		return
	}

	sent = 0

	for sent < echo_n {
		n, send_err := net.send_tcp(client, wire[sent:echo_n])

		if send_err != nil || n <= 0 {
			return
		}

		sent += n
	}

	job.sent_ok = true
}

@(test)
ws_independent_odin_peer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 30 * time.Second)
	listener, listen_err := net.listen_tcp({net.IP4_Loopback, 0})
	testing.expect(t, listen_err == nil, "listen")
	endpoint, bound_err := net.bound_endpoint(listener)
	testing.expect(t, bound_err == .None && endpoint.port > 0, "bound port")

	job := Ws_Peer_Job {
		listener = listener,
	}

	worker := thread.create(ws_peer_serve)
	worker.data = &job
	thread.start(worker)

	port_buf: [8]u8
	port := fmt.bprintf(port_buf[:], "%d", endpoint.port)
	stdout, stderr, ran := ws_peer_program(port)
	defer delete(stdout)
	defer delete(stderr)
	net.close(listener)
	thread.join(worker)
	thread.destroy(worker)

	testing.expect(t, ran, string(stderr))
	testing.expect(t, string(stdout) == "okami-ws-peer", string(stdout))
	testing.expect(t, job.fields_ok, "upgrade fields rejected")
	testing.expect(t, job.payload_ok, "client frame did not decode")
	testing.expect(t, job.sent_ok, "echo frame was not sent")
}

// ODIN, when set by the test runner, is the staged compiler.
ws_peer_program :: proc(port: string) -> (stdout, stderr: []u8, ran: bool) {
	compiler := os.get_env("ODIN", context.temp_allocator)

	if compiler == "" {
		compiler = "odin"
	}

	tmp := os.get_env("TMPDIR", context.temp_allocator)

	if tmp == "" {
		tmp = "/tmp"
	}

	template := fmt.tprintf("%s/odin-test-peer.XXXXXX", strings.trim_right(tmp, "/"))
	raw := make([]byte, len(template) + 1)
	defer delete(raw)
	copy(raw, template)
	made := posix.mkdtemp(raw_data(raw))

	if made == nil {
		stderr = transmute([]u8)strings.clone(string(posix.strerror()))
		return
	}

	work := string(made)
	defer os.remove_all(work)
	binary := fmt.tprintf("%s/peer", work)
	build_state, build_out, build_err, build_error := os.process_exec(
		{
			command = {
				compiler,
				"build",
				#directory + "/peer",
				"-thread-count:1",
				"-vet",
				"-warnings-as-errors",
				fmt.tprintf("-out:%s", binary),
			},
		},
		context.allocator,
	)
	delete(build_out)

	if build_error != nil {
		delete(build_err)
		stderr = transmute([]u8)fmt.aprintf("%v", build_error)
		return
	}

	if !build_state.success || build_state.exit_code != 0 {
		stderr = build_err
		return
	}

	delete(build_err)
	state, program_out, program_err, run_error := os.process_exec(
		{command = {binary, "127.0.0.1", port}},
		context.allocator,
	)
	stdout = program_out
	stderr = program_err
	ran = run_error == nil && state.success && state.exit_code == 0
	return
}
