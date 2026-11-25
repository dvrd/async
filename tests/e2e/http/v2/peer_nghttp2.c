/* Independent HTTP/2 server: libnghttp2, not this package. Cleartext with
 * prior knowledge, one connection, then exit.
 *
 *   peer_nghttp2 version
 *   peer_nghttp2 server <requests before graceful shutdown>
 *
 * Every response carries trailers. /stream and /cancel send ?bytes= octets of
 * the repeating a..w pattern, /headers adds a 50000 octet field, and any other
 * path echoes the request body. Events are JSON lines on stdout.
 */
#include <nghttp2/nghttp2.h>

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define LARGE_FIELD 50000
#define MAX_BODY (1 << 20)

typedef struct {
	int32_t id;
	char path[256];
	char method[32];
	char seen_trailer[64];
	uint8_t *body;
	size_t body_len;
	size_t target;
	size_t sent;
	int pattern;
	int responded;
} Stream;

typedef struct {
	int fd;
	int requests;
	int shutdown_after;
	int shutdown_sent;
	int closed;
	int resets;
	int failed;
} Peer;

static char large_field[LARGE_FIELD];

static nghttp2_nv field(const char *name, const char *value, size_t value_len) {
	nghttp2_nv nv = {(uint8_t *)name, (uint8_t *)value, strlen(name), value_len, NGHTTP2_NV_FLAG_NONE};
	return nv;
}

static size_t query_bytes(const char *path, size_t fallback) {
	const char *found = strstr(path, "bytes=");
	if (found == NULL) return fallback;
	return (size_t)strtoull(found + 6, NULL, 10);
}

static ssize_t send_callback(nghttp2_session *session, const uint8_t *data, size_t length, int flags, void *user) {
	Peer *peer = user;
	ssize_t n;
	(void)session;
	(void)flags;
	n = send(peer->fd, data, length, 0);
	if (n < 0) {
		if (errno == EAGAIN || errno == EINTR) return NGHTTP2_ERR_WOULDBLOCK;
		return NGHTTP2_ERR_CALLBACK_FAILURE;
	}
	return n;
}

static ssize_t read_body(nghttp2_session *session, int32_t id, uint8_t *buf, size_t length, uint32_t *flags,
                         nghttp2_data_source *source, void *user) {
	Stream *stream = source->ptr;
	size_t amount = stream->target - stream->sent;
	size_t i;
	(void)user;
	if (amount > length) amount = length;
	for (i = 0; i < amount; i++) {
		buf[i] = stream->pattern ? (uint8_t)('a' + (stream->sent + i) % 23) : stream->body[stream->sent + i];
	}
	stream->sent += amount;
	if (stream->sent == stream->target) {
		char count[32];
		nghttp2_nv trailers[3];
		int n = snprintf(count, sizeof(count), "%zu", stream->sent);
		trailers[0] = field("x-peer-bytes", count, (size_t)n);
		trailers[1] = field("x-seen-trailer", stream->seen_trailer, strlen(stream->seen_trailer));
		trailers[2] = field("x-peer-trailer", "done", 4);
		*flags |= NGHTTP2_DATA_FLAG_EOF | NGHTTP2_DATA_FLAG_NO_END_STREAM;
		if (nghttp2_submit_trailer(session, id, trailers, 3) != 0) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
	}
	return (ssize_t)amount;
}

static int respond(nghttp2_session *session, Stream *stream) {
	nghttp2_nv headers[5];
	size_t count = 0;
	nghttp2_data_provider provider;
	if (stream->responded) return 0;
	stream->responded = 1;
	headers[count++] = field(":status", "200", 3);
	headers[count++] = field("x-peer-method", stream->method, strlen(stream->method));
	headers[count++] = field("x-repeated", "one", 3);
	headers[count++] = field("x-repeated", "two", 3);
	if (strncmp(stream->path, "/headers", 8) == 0) {
		headers[count++] = field("x-peer-large", large_field, LARGE_FIELD);
	}
	if (strncmp(stream->path, "/stream", 7) == 0 || strncmp(stream->path, "/cancel", 7) == 0) {
		stream->pattern = 1;
		stream->target = query_bytes(stream->path, 262144);
	} else {
		stream->target = stream->body_len;
	}
	provider.source.ptr = stream;
	provider.read_callback = read_body;
	return nghttp2_submit_response(session, stream->id, headers, count, &provider);
}

static int on_begin_headers(nghttp2_session *session, const nghttp2_frame *frame, void *user) {
	Stream *stream;
	(void)user;
	if (frame->hd.type != NGHTTP2_HEADERS || frame->headers.cat != NGHTTP2_HCAT_REQUEST) return 0;
	stream = calloc(1, sizeof(*stream));
	if (stream == NULL) return NGHTTP2_ERR_CALLBACK_FAILURE;
	stream->id = frame->hd.stream_id;
	return nghttp2_session_set_stream_user_data(session, stream->id, stream);
}

static int on_header(nghttp2_session *session, const nghttp2_frame *frame, const uint8_t *name, size_t name_len,
                     const uint8_t *value, size_t value_len, uint8_t flags, void *user) {
	Stream *stream = nghttp2_session_get_stream_user_data(session, frame->hd.stream_id);
	(void)flags;
	(void)user;
	if (stream == NULL || frame->hd.type != NGHTTP2_HEADERS) return 0;
	if (name_len == 5 && memcmp(name, ":path", 5) == 0 && value_len < sizeof(stream->path)) {
		memcpy(stream->path, value, value_len);
	} else if (name_len == 7 && memcmp(name, ":method", 7) == 0 && value_len < sizeof(stream->method)) {
		memcpy(stream->method, value, value_len);
	} else if (name_len == 16 && memcmp(name, "x-native-trailer", 16) == 0 && value_len < sizeof(stream->seen_trailer)) {
		memcpy(stream->seen_trailer, value, value_len);
		stream->seen_trailer[value_len] = 0;
	}
	return 0;
}

static int on_data_chunk(nghttp2_session *session, uint8_t flags, int32_t id, const uint8_t *data, size_t length,
                         void *user) {
	Stream *stream = nghttp2_session_get_stream_user_data(session, id);
	uint8_t *grown;
	(void)flags;
	(void)user;
	if (stream == NULL) return 0;
	if (stream->body_len + length > MAX_BODY) return NGHTTP2_ERR_CALLBACK_FAILURE;
	grown = realloc(stream->body, stream->body_len + length);
	if (grown == NULL) return NGHTTP2_ERR_CALLBACK_FAILURE;
	memcpy(grown + stream->body_len, data, length);
	stream->body = grown;
	stream->body_len += length;
	return 0;
}

static int on_frame_recv(nghttp2_session *session, const nghttp2_frame *frame, void *user) {
	Peer *peer = user;
	Stream *stream = nghttp2_session_get_stream_user_data(session, frame->hd.stream_id);
	if (frame->hd.type == NGHTTP2_RST_STREAM) peer->resets += 1;
	if (stream == NULL || (frame->hd.type != NGHTTP2_HEADERS && frame->hd.type != NGHTTP2_DATA)) return 0;
	if (frame->hd.type == NGHTTP2_HEADERS && frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
		peer->requests += 1;
		printf("{\"event\":\"request\",\"stream\":%d,\"method\":\"%s\",\"path\":\"%s\"}\n", stream->id, stream->method,
		       stream->path);
		fflush(stdout);
		/* A graceful shutdown while exchanges are still active: the notice, then
		 * the final GOAWAY naming the last stream this peer will finish. */
		if (!peer->shutdown_sent && peer->shutdown_after > 0 && peer->requests >= peer->shutdown_after) {
			peer->shutdown_sent = 1;
			if (nghttp2_submit_shutdown_notice(session) != 0) return NGHTTP2_ERR_CALLBACK_FAILURE;
			if (nghttp2_submit_goaway(session, NGHTTP2_FLAG_NONE, frame->hd.stream_id, NGHTTP2_NO_ERROR, NULL, 0) != 0) {
				return NGHTTP2_ERR_CALLBACK_FAILURE;
			}
		}
	}
	if (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) {
		if (respond(session, stream) != 0) return NGHTTP2_ERR_CALLBACK_FAILURE;
	}
	return 0;
}

static int on_stream_close(nghttp2_session *session, int32_t id, uint32_t error_code, void *user) {
	Peer *peer = user;
	Stream *stream = nghttp2_session_get_stream_user_data(session, id);
	if (stream == NULL) return 0;
	peer->closed += 1;
	printf("{\"event\":\"stream_done\",\"stream\":%d,\"received\":%zu,\"sent\":%zu,\"error\":%u}\n", id, stream->body_len,
	       stream->sent, error_code);
	fflush(stdout);
	free(stream->body);
	free(stream);
	return 0;
}

static int serve(int shutdown_after) {
	struct sockaddr_in address;
	socklen_t address_len = sizeof(address);
	nghttp2_session_callbacks *callbacks;
	nghttp2_session *session;
	nghttp2_settings_entry settings[2] = {
		{NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 100},
		{NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 65535},
	};
	Peer peer = {0};
	int listener, one = 1;
	size_t i;

	for (i = 0; i < LARGE_FIELD; i++) large_field[i] = (char)('a' + i % 23);
	listener = socket(AF_INET, SOCK_STREAM, 0);
	if (listener < 0) return 1;
	memset(&address, 0, sizeof(address));
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0 || listen(listener, 1) != 0) return 1;
	if (getsockname(listener, (struct sockaddr *)&address, &address_len) != 0) return 1;
	printf("{\"event\":\"ready\",\"address\":\"127.0.0.1:%d\",\"http2_implementation\":\"nghttp2 %s\"}\n",
	       ntohs(address.sin_port), nghttp2_version(0)->version_str);
	fflush(stdout);
	peer.fd = accept(listener, NULL, NULL);
	if (peer.fd < 0) return 1;
	setsockopt(peer.fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
	peer.shutdown_after = shutdown_after;

	if (nghttp2_session_callbacks_new(&callbacks) != 0) return 1;
	nghttp2_session_callbacks_set_send_callback(callbacks, send_callback);
	nghttp2_session_callbacks_set_on_begin_headers_callback(callbacks, on_begin_headers);
	nghttp2_session_callbacks_set_on_header_callback(callbacks, on_header);
	nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, on_data_chunk);
	nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, on_frame_recv);
	nghttp2_session_callbacks_set_on_stream_close_callback(callbacks, on_stream_close);
	if (nghttp2_session_server_new(&session, callbacks, &peer) != 0) return 1;
	nghttp2_session_callbacks_del(callbacks);
	if (nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, settings, 2) != 0) return 1;

	while (nghttp2_session_want_read(session) || nghttp2_session_want_write(session)) {
		struct pollfd waiting = {peer.fd, POLLIN, 0};
		uint8_t input[16384];
		ssize_t n;
		if (nghttp2_session_send(session) != 0) {
			peer.failed = 1;
			break;
		}
		if (!nghttp2_session_want_read(session)) continue;
		if (poll(&waiting, 1, 15000) <= 0) {
			peer.failed = 1;
			break;
		}
		n = recv(peer.fd, input, sizeof(input), 0);
		if (n == 0) break;
		if (n < 0) {
			if (errno == EINTR) continue;
			peer.failed = 1;
			break;
		}
		if (nghttp2_session_mem_recv(session, input, (size_t)n) != n) {
			peer.failed = 1;
			break;
		}
	}

	printf("{\"event\":\"result\",\"success\":%s,\"requests\":%d,\"closed\":%d,\"resets\":%d,\"goaway\":%s}\n",
	       peer.failed ? "false" : "true", peer.requests, peer.closed, peer.resets, peer.shutdown_sent ? "true" : "false");
	fflush(stdout);
	nghttp2_session_del(session);
	close(peer.fd);
	close(listener);
	return peer.failed;
}

int main(int argc, char **argv) {
	if (argc == 2 && strcmp(argv[1], "version") == 0) {
		printf("nghttp2 %s\n", nghttp2_version(0)->version_str);
		return 0;
	}
	if (argc == 3 && strcmp(argv[1], "server") == 0) return serve(atoi(argv[2]));
	fprintf(stderr, "usage: peer_nghttp2 version | server <requests before graceful shutdown>\n");
	return 2;
}
