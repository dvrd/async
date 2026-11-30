package http3

import credentials "shared:async/tls/credentials"
import credential_store "shared:async/tls/credentials/store"
import "core:fmt"
import "core:net"
import "core:os"
import "core:testing"
import "core:time"

put_u16 :: proc(dst: []u8, v: int) {
	dst[0] = u8(v >> 8)
	dst[1] = u8(v)
}

curl_log_dir :: proc() -> string {
	return temp_path("webtools-h3-tests")
}

@(test)
h3_quic_curl_get :: proc(t: ^testing.T) {
	curl_get_fixture(t, false)
}

@(test)
h3_qpack_independent_curl_zero_capacity_fallback :: proc(t: ^testing.T) {
	curl_get_fixture(t, true)
}

curl_get_fixture :: proc(t: ^testing.T, use_qpack: bool) {
	testing.set_fail_timeout(t, 20 * time.Second)
	curl, has_curl := interop_curl(t, .Curl_HTTP3)
	if !has_curl {
		return
	}
	_ = os.make_directory(curl_log_dir())
	server := new(Live)
	defer free(server)
	defer live_close(server)
	cred, ce := credentials.create(
		#load("../../../tests/testdata/credentials/rsa2048-valid.pem"),
		#load("../../../tests/testdata/credentials/rsa2048.pem"),
		{},
		context.allocator,
	)
	testing.expect_value(t, ce, .None)
	if ce != .None {
		return
	}
	store, se := credential_store.create({}, context.allocator)
	testing.expect_value(t, se.kind, .None)

	if se.kind != .None {
		credentials.destroy(&cred)
		return
	}

	defer {
		live_close(server)
		credential_store.destroy(&store)
	}

	re := credential_store.replace(store, &cred)
	testing.expect_value(t, re.kind, .None)

	if re.kind != .None {
		credentials.destroy(&cred)
		return
	}

	server.config = {
		endpoint    = {net.IP4_Loopback, 0},
		credentials = store,
	}

	response_fields := [2]Field{{"x-dynamic", "independent-peer", false}, {"set-cookie", "session=synthetic", false}}

	if use_qpack {
		server.config.qpack = {
			table_capacity  = 4096,
			blocked_streams = 4,
		}

		server.config.on_request_user = &response_fields
		server.config.on_request = proc(data: rawptr, r: ^Server_Request, out: ^Server_Response) -> Response_Status {
			fields := cast(^[2]Field)data
			out^ = {
				status  = 200,
				headers = fields[:],
				body    = transmute([]u8)string(CURL_BODY),
			}

			return .Ready
		}
	}

	port, ok := live_listen(server)
	testing.expect(t, ok, server.reason)
	if !ok {
		return
	}
	url: [80]u8
	target := fmt.bprintf(url[:], "https://127.0.0.1:%d/", port)
	command := [?]string{curl, "--http3-only", "-k", "--max-time", "5", "-sS", target}
	// Both curl cases and sanitizer processes can run concurrently. The bound
	// listener port distinguishes their live output files without shared truncation.
	output_path_buffer, error_path_buffer: [256]u8
	out_path := fmt.bprintf(output_path_buffer[:], "%s/h3-curl-%d-stdout.txt", curl_log_dir(), port)
	err_path := fmt.bprintf(error_path_buffer[:], "%s/h3-curl-%d-stderr.txt", curl_log_dir(), port)
	stdout, oerr := os.open(out_path, {.Read, .Write, .Create, .Trunc})
	testing.expect(t, oerr == nil)
	if oerr != nil {
		return
	}
	defer os.close(stdout)
	stderr, eerr := os.open(err_path, {.Read, .Write, .Create, .Trunc})
	testing.expect(t, eerr == nil)
	if eerr != nil {
		return
	}
	defer os.close(stderr)
	child, perr := os.process_start({command = command[:], stdout = stdout, stderr = stderr})
	testing.expect(t, perr == nil)
	if perr != nil {
		return
	}
	reaped := false
	defer {
		if !reaped {
			_ = os.process_kill(child)
			_, _ = os.process_wait(child)
		}
	}

	start := time.tick_now()
	state: os.Process_State

	for time.tick_since(start) < 8 * time.Second {
		st, werr := os.process_wait(child, 0)

		if werr == nil && st.exited {
			state = st
			reaped = true
			break
		}

		live_step(server)
	}

	if !reaped {
		_ = os.process_kill(child)
		state, _ = os.process_wait(child)
		reaped = true
	}

	body: [256]u8
	bn := 0

	if _, serr := os.seek(stdout, 0, .Start); serr == nil {
		bn, _ = os.read(stdout, body[:])
	}

	err_note: [1500]u8
	en := 0

	if _, serr := os.seek(stderr, 0, .Start); serr == nil {
		en, _ = os.read(stderr, err_note[:])
	}

	fmt.printf("curl-command")
	for arg in command {
		fmt.printf(" %s", arg)
	}
	fmt.printf(
		"\ncurl-exit %d complete %v request %v response %v\ncurl-body %s\n",
		state.exit_code,
		server.complete,
		server.request_decoded,
		server.response_built,
		string(body[:bn]),
	)
	if en > 0 {
		fmt.printf("curl-stderr %s\n", string(err_note[:en]))
	}
	testing.expect(t, server.installed, server.reason)
	testing.expect(t, server.complete, server.reason)
	testing.expect(t, server.request_decoded, server.reason)
	testing.expect(t, server.response_built, server.reason)
	testing.expect(t, !server.dead || server.graceful, server.reason)
	testing.expect_value(t, state.exit_code, 0)
	testing.expect(t, string(body[:bn]) == CURL_BODY, string(body[:bn]))

	if use_qpack {
		testing.expect(t, server.qpack.peer_settings)
		testing.expect_value(t, server.qpack.stats.encoded_inserts, u64(0))
	}
}
