package v1

import http "shared:async/http"
import "core:fmt"
import "core:net"
import "core:os"
import "core:strings"
import "core:testing"
import "core:thread"
import "core:time"

// Independent HTTP/1.1 peer: system curl speaks the request, this package
// decodes it and encodes the response curl reads back.
H1_Curl_Job :: struct {
	listener:  net.TCP_Socket,
	decode_ok: bool,
	head_ok:   bool,
	sent_ok:   bool,
}

@(private)
h1_curl_serve :: proc(worker: ^thread.Thread) {
	job := cast(^H1_Curl_Job)worker.data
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

	storage: [16]http.Header
	request, status := request_head_decode(string(buf[:filled]), storage[:])
	job.decode_ok =
		status == .None &&
		request.method == "GET" &&
		request.path == "/peer" &&
		request.version == "HTTP/1.1" &&
		len(request.headers) > 0

	body := "okami-h1-peer"
	meta := http.Response_Head {
		status         = 200,
		content_length = i64(len(body)),
	}

	wire: [512]u8
	written, encode_err := response_head_encode(wire[:], meta)
	head := string(wire[:written])
	job.head_ok =
		encode_err.kind == .None &&
		strings.contains(head, "HTTP/1.1 200") &&
		strings.contains(head, "Content-Length: 13\r\n")

	if !job.head_ok || written + len(body) > len(wire) {
		return
	}

	copy(wire[written:], body)
	total := written + len(body)
	sent := 0

	for sent < total {
		n, send_err := net.send_tcp(client, wire[sent:total])

		if send_err != nil || n <= 0 {
			return
		}

		sent += n
	}

	job.sent_ok = true
}

@(test)
h1_curl_peer :: proc(t: ^testing.T) {
	testing.set_fail_timeout(t, 8 * time.Second)
	curl := "/usr/bin/curl"
	testing.expect(t, os.exists(curl), "system curl missing")

	listener, listen_err := net.listen_tcp({net.IP4_Loopback, 0})
	testing.expect(t, listen_err == nil, "listen")
	endpoint, bound_err := net.bound_endpoint(listener)
	testing.expect(t, bound_err == .None && endpoint.port > 0, "bound port")

	job := H1_Curl_Job {
		listener = listener,
	}

	worker := thread.create(h1_curl_serve)
	worker.data = &job
	thread.start(worker)

	url_buf: [64]u8
	url := fmt.bprintf(url_buf[:], "http://127.0.0.1:%d/peer", endpoint.port)
	state, stdout, stderr, exec_err := os.process_exec(
		{command = {curl, "-sf", "--http1.1", "--max-time", "5", url}},
		context.allocator,
	)
	defer delete(stdout)
	defer delete(stderr)
	net.close(listener)
	thread.join(worker)
	thread.destroy(worker)

	testing.expect(t, exec_err == nil && state.success && state.exit_code == 0, string(stderr))
	testing.expect(t, string(stdout) == "okami-h1-peer", string(stdout))
	testing.expect(t, job.decode_ok, "curl request did not decode")
	testing.expect(t, job.head_ok, "response head was not encoded")
	testing.expect(t, job.sent_ok, "response was not sent")
}
