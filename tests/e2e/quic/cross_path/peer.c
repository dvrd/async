#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    ngtcp2_conn *quic;
    nghttp3_conn *http;
    SSL *ssl;
    ngtcp2_crypto_ossl_ctx *crypto;
    ngtcp2_crypto_conn_ref ref;
    ngtcp2_cid initial, preferred, odcid;
    struct sockaddr_in local;
    int socket, retired, requests, relayed, corrupted, duplicates;
} Server;

static void check(int ok, const char *why) {
    if (!ok) {
        fprintf(stderr, "%s\n", why);
        ERR_print_errors_fp(stderr);
        exit(1);
    }
}

static ngtcp2_tstamp now(void) {
    struct timespec ts;
    check(clock_gettime(CLOCK_MONOTONIC, &ts) == 0, "clock_gettime");
    return (ngtcp2_tstamp)ts.tv_sec * NGTCP2_SECONDS + ts.tv_nsec;
}

static int listen_udp(struct sockaddr_in *address) {
    *address = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    socklen_t len = sizeof(*address);
    check(fd >= 0 && bind(fd, (struct sockaddr *)address, len) == 0 &&
          getsockname(fd, (struct sockaddr *)address, &len) == 0, "bind loopback");
    return fd;
}

static int select_h3(SSL *ssl, const unsigned char **out, unsigned char *len,
                     const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl; (void)arg;
    static const unsigned char h3[] = {2, 'h', '3'};
    return SSL_select_next_proto((unsigned char **)out, len, h3, sizeof(h3), in, inlen)
           == OPENSSL_NPN_NEGOTIATED ? SSL_TLSEXT_ERR_OK : SSL_TLSEXT_ERR_ALERT_FATAL;
}

static void random_bytes(uint8_t *p, size_t size, const ngtcp2_rand_ctx *ctx) {
    (void)ctx;
    check(RAND_bytes(p, (int)size) == 1, "random bytes");
}

static int new_cid(ngtcp2_conn *conn, ngtcp2_cid *cid, ngtcp2_stateless_reset_token *token,
                   size_t size, void *user) {
    (void)conn; (void)user;
    cid->datalen = size;
    random_bytes(cid->data, size, NULL);
    random_bytes(token->data, sizeof(token->data), NULL);
    return 0;
}

static int remove_cid(ngtcp2_conn *conn, const ngtcp2_cid *cid, void *user) {
    (void)conn;
    Server *s = user;
    if (ngtcp2_cid_eq(cid, &s->preferred)) s->retired = 1;
    return 0;
}

static ngtcp2_conn *get_conn(ngtcp2_crypto_conn_ref *ref) {
    return ((Server *)ref->user_data)->quic;
}

static nghttp3_ssize response_body(nghttp3_conn *conn, int64_t stream, nghttp3_vec *vec,
                                    size_t count, uint32_t *flags, void *user, void *stream_user) {
    (void)conn; (void)stream; (void)user; (void)stream_user;
    check(count > 0, "no response buffer");
    vec[0] = (nghttp3_vec){(uint8_t *)"OK", 2};
    *flags |= NGHTTP3_DATA_FLAG_EOF;
    return 1;
}

static int request_headers(nghttp3_conn *conn, int64_t stream, int fin, void *user, void *stream_user) {
    (void)fin; (void)stream_user;
    Server *s = user;
    const nghttp3_nv status = {.name = (uint8_t *)":status", .namelen = 7,
                               .value = (uint8_t *)"200", .valuelen = 3};
    nghttp3_data_reader reader = {.read_data = response_body};
    ++s->requests;
    return nghttp3_conn_submit_response(conn, stream, &status, 1, &reader);
}

static int tx_key(ngtcp2_conn *conn, ngtcp2_encryption_level level, void *user) {
    Server *s = user;
    if (level != NGTCP2_ENCRYPTION_LEVEL_1RTT) return 0;
    nghttp3_callbacks callbacks = {.end_headers = request_headers};
    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    int64_t ctrl, encoder, decoder;
    check(nghttp3_conn_server_new(&s->http, &callbacks, &settings, NULL, s) == 0 &&
          ngtcp2_conn_open_uni_stream(conn, &ctrl, NULL) == 0 &&
          ngtcp2_conn_open_uni_stream(conn, &encoder, NULL) == 0 &&
          ngtcp2_conn_open_uni_stream(conn, &decoder, NULL) == 0 &&
          nghttp3_conn_bind_control_stream(s->http, ctrl) == 0 &&
          nghttp3_conn_bind_qpack_streams(s->http, encoder, decoder) == 0, "bind HTTP/3 streams");
    nghttp3_conn_set_max_client_streams_bidi(s->http, 16);
    return 0;
}

static int stream_data(ngtcp2_conn *conn, uint32_t flags, int64_t stream, uint64_t offset,
                       const uint8_t *data, size_t size, void *user, void *stream_user) {
    (void)offset; (void)stream_user;
    Server *s = user;
    nghttp3_ssize n = nghttp3_conn_read_stream2(s->http, stream, data, size,
                                                 (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0, now());
    check(n >= 0, nghttp3_strerror((int)n));
    ngtcp2_conn_extend_max_stream_offset(conn, stream, (uint64_t)n);
    ngtcp2_conn_extend_max_offset(conn, (uint64_t)n);
    return 0;
}

static void connect_peer(Server *s, SSL_CTX *ctx, const ngtcp2_path *path, const ngtcp2_pkt_hd *hd) {
    const ngtcp2_callbacks cb = {
        .recv_client_initial = ngtcp2_crypto_recv_client_initial_cb,
        .recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb,
        .encrypt = ngtcp2_crypto_encrypt_cb, .decrypt = ngtcp2_crypto_decrypt_cb,
        .hp_mask = ngtcp2_crypto_hp_mask_cb, .update_key = ngtcp2_crypto_update_key_cb,
        .delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb,
        .delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb,
        .get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb,
        .rand = random_bytes, .get_new_connection_id2 = new_cid,
        .remove_connection_id = remove_cid, .recv_stream_data = stream_data, .recv_tx_key = tx_key
    };
    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = now();
    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_streams_uni = params.initial_max_streams_bidi = 16;
    params.initial_max_stream_data_bidi_remote = params.initial_max_stream_data_uni = 65536;
    params.initial_max_data = 1 << 20;
    params.active_connection_id_limit = 4;
    params.original_dcid_present = params.preferred_addr_present = 1;
    params.original_dcid = s->odcid = hd->dcid;
    params.preferred_addr.ipv4_present = 1;
    params.preferred_addr.ipv4 = s->local;
    s->initial.datalen = s->preferred.datalen = 8;
    random_bytes(s->initial.data, 8, NULL);
    random_bytes(s->preferred.data, 8, NULL);
    params.preferred_addr.cid = s->preferred;
    random_bytes(params.preferred_addr.stateless_reset_token, NGTCP2_STATELESS_RESET_TOKENLEN, NULL);
    check(ngtcp2_conn_server_new(&s->quic, &hd->scid, &s->initial, path, hd->version,
                                 &cb, &settings, &params, NULL, s) == 0, "create QUIC connection");
    s->ssl = SSL_new(ctx);
    check(s->ssl && ngtcp2_crypto_ossl_ctx_new(&s->crypto, s->ssl) == 0 &&
          ngtcp2_crypto_ossl_configure_server_session(s->ssl) == 0, "create TLS session");
    s->ref = (ngtcp2_crypto_conn_ref){.get_conn = get_conn, .user_data = s};
    SSL_set_app_data(s->ssl, &s->ref);
    SSL_set_accept_state(s->ssl);
    ngtcp2_conn_set_tls_native_handle(s->quic, s->crypto);
}

static void send_copy(Server *s, const uint8_t *buf, size_t size, const ngtcp2_path *path) {
    check(sendto(s->socket, buf, size, 0, path->remote.addr, path->remote.addrlen) == (ssize_t)size,
          "send server datagram");
}

static void flush(Server *s) {
    for (;;) {
        int64_t stream = -1;
        int fin = 0;
        nghttp3_vec http_vec[8];
        ngtcp2_vec vec[8];
        // Release the first response once ngtcp2 reports removal. This lets
        // its CID grace period expire before the client initiates migration.
        int send_http = s->http && (s->requests != 1 || s->retired);
        nghttp3_ssize count = send_http ? nghttp3_conn_writev_stream(s->http, &stream, &fin, http_vec, 8) : 0;
        check(count >= 0, "HTTP/3 write");
        for (int i = 0; i < count; ++i) vec[i] = (ngtcp2_vec){http_vec[i].base, http_vec[i].len};
        ngtcp2_path_storage path;
        ngtcp2_path_storage_zero(&path);
        uint8_t buf[1500];
        ngtcp2_ssize consumed;
        ngtcp2_tstamp ts = now();
        ngtcp2_ssize n = ngtcp2_conn_writev_stream(s->quic, &path.path, NULL, buf, sizeof(buf),
            &consumed, fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0, stream, vec, (size_t)count, ts);
        check(n >= 0, ngtcp2_strerror((int)n));
        if (consumed >= 0 && stream >= 0)
            check(nghttp3_conn_add_write_offset(s->http, stream, (size_t)consumed) == 0, "HTTP/3 write offset");
        if (!n) break;
        if (s->relayed && !(buf[0] & 0x80)) {
            buf[n-1] ^= 1;
            send_copy(s, buf, (size_t)n, &path.path);
            ++s->corrupted;
            buf[n-1] ^= 1;
            send_copy(s, buf, (size_t)n, &path.path);
            ++s->duplicates;
        }
        send_copy(s, buf, (size_t)n, &path.path);
        ngtcp2_conn_update_pkt_tx_time(s->quic, ts);
    }
}

static void read_packet(Server *s, SSL_CTX *ctx, int fd) {
    uint8_t buf[65536];
    struct sockaddr_in remote;
    socklen_t len = sizeof(remote);
    ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&remote, &len);
    check(n > 0, "receive datagram");
    if (fd != s->socket && !s->relayed++) {
        check(s->quic && n >= 9 && !(buf[0] & 0x80), "expected short header at relay");
        check(s->retired, "preferred CID was not retired before relay");
        check(memcmp(buf+1, s->initial.data, 8) && memcmp(buf+1, s->preferred.data, 8),
              "relay reused original or declined CID");
    }
    ngtcp2_path path = {.local = {(struct sockaddr *)&s->local, sizeof(s->local)},
                        .remote = {(struct sockaddr *)&remote, len}};
    ngtcp2_pkt_hd hd;
    if (ngtcp2_accept(&hd, buf, (size_t)n) == 0) {
        if (!s->quic) connect_peer(s, ctx, &path, &hd);
        else check(ngtcp2_cid_eq(&hd.dcid, &s->odcid) || ngtcp2_cid_eq(&hd.dcid, &s->initial),
                   "second connection");
    }
    check(s->quic != NULL, "expected Initial packet");
    int rv = ngtcp2_conn_read_pkt(s->quic, &path, NULL, buf, (size_t)n, now());
    if (rv == NGTCP2_ERR_DRAINING && s->requests == 2) return;
    check(rv == 0, ngtcp2_strerror(rv));
}

int main(int argc, char **argv) {
    check(argc == 3 && strcmp(argv[1], "--fixtures") == 0, "usage: peer --fixtures DIR");
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    check(ctx && SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION), "TLS context");
    char cert[4096], key[4096];
    snprintf(cert, sizeof(cert), "%s/server.pem", argv[2]);
    snprintf(key, sizeof(key), "%s/server-key.pem", argv[2]);
    check(SSL_CTX_use_certificate_chain_file(ctx, cert) == 1 &&
          SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) == 1, "server credentials");
    SSL_CTX_set_alpn_select_cb(ctx, select_h3, NULL);
    Server s = {0};
    struct sockaddr_in relay;
    s.socket = listen_udp(&s.local);
    struct pollfd sockets[] = {{s.socket, POLLIN, 0}, {listen_udp(&relay), POLLIN, 0}};
    printf("READY 127.0.0.1:%u 127.0.0.1:%u\n", ntohs(s.local.sin_port), ntohs(relay.sin_port));
    fflush(stdout);
    ngtcp2_tstamp deadline = now() + 20 * NGTCP2_SECONDS, finish = 0;
    while (now() < deadline && (!finish || now() < finish)) {
        int ready = poll(sockets, 2, 5);
        if (ready < 0 && errno == EINTR) continue;
        check(ready >= 0, "poll sockets");
        for (size_t i = 0; i < 2; ++i)
            if (sockets[i].revents & POLLIN) read_packet(&s, ctx, sockets[i].fd);
        if (!s.quic || ngtcp2_conn_in_draining_period(s.quic)) continue;
        if (ngtcp2_conn_get_expiry(s.quic) <= now())
            check(ngtcp2_conn_handle_expiry(s.quic, now()) == 0, "QUIC timer");
        flush(&s);
        if (!finish && s.requests == 2) finish = now() + 200 * NGTCP2_MILLISECONDS;
    }
    check(s.requests == 2 && s.retired && s.relayed && s.corrupted && s.duplicates,
          "incomplete cross-path exchange");
    puts("PASS independent cross-path response with corrupted/duplicate UDP copies");
    nghttp3_conn_del(s.http);
    SSL_free(s.ssl);
    ngtcp2_crypto_ossl_ctx_del(s.crypto);
    ngtcp2_conn_del(s.quic);
    SSL_CTX_free(ctx);
    close(sockets[1].fd);
    close(s.socket);
    return 0;
}
