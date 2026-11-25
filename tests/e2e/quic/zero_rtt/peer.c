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
    const char *scenario;
    int server, fd, index;
    SSL_CTX *ctx;
    SSL_SESSION *ticket;
    uint8_t params[512], secret[32];
    size_t params_len;
    struct sockaddr_in local;
} Run;

typedef struct {
    Run *run;
    ngtcp2_conn *quic;
    nghttp3_conn *http;
    SSL *ssl;
    ngtcp2_crypto_ossl_ctx *crypto;
    ngtcp2_crypto_conn_ref ref;
    struct sockaddr_in remote;
    ngtcp2_cid initial, scid;
    int handshake, attempted, early_frame, early_requests, requests, status, done, draining;
    size_t body_len;
} Peer;

static int scenario(const Run *r, const char *name) {
    return strcmp(r->scenario, name) == 0;
}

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
    (void)conn;
    Peer *p = user;
    check(p->run->server || !scenario(p->run, "zero"), "CID issued for zero-length source CID");
    cid->datalen = size;
    random_bytes(cid->data, size, NULL);
    random_bytes(token->data, sizeof(token->data), NULL);
    return 0;
}

static ngtcp2_conn *get_conn(ngtcp2_crypto_conn_ref *ref) {
    return ((Peer *)ref->user_data)->quic;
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
    Peer *s = user;
    if (!s->run->server) return 0;
    s->early_requests += s->early_frame;
    const nghttp3_nv status = {.name = (uint8_t *)":status", .namelen = 7,
                               .value = (uint8_t *)"200", .valuelen = 3};
    nghttp3_data_reader reader = {.read_data = response_body};
    ++s->requests;
    return nghttp3_conn_submit_response(conn, stream, &status, 1, &reader);
}

static int response_header(nghttp3_conn *conn, int64_t stream, int32_t token,
                           nghttp3_rcbuf *name, nghttp3_rcbuf *value, uint8_t flags,
                           void *user, void *stream_user) {
    (void)conn; (void)stream; (void)name; (void)flags; (void)stream_user;
    Peer *p = user;
    if (token == NGHTTP3_QPACK_TOKEN__STATUS) {
        nghttp3_vec v = nghttp3_rcbuf_get_buf(value);
        check(v.len == 3 && memcmp(v.base, "200", 3) == 0, "expected :status 200");
        p->status = 200;
    }
    return 0;
}

static int body_data(nghttp3_conn *conn, int64_t stream, const uint8_t *data, size_t len,
                     void *user, void *stream_user) {
    (void)conn; (void)stream; (void)stream_user;
    Peer *p = user;
    check(len <= 2 - p->body_len && !memcmp(data, &"OK"[p->body_len], len), "response body");
    p->body_len += len;
    return 0;
}

static int end_response(nghttp3_conn *conn, int64_t stream, void *user, void *stream_user) {
    (void)conn; (void)stream; (void)stream_user;
    Peer *p = user;
    check(p->status == 200 && p->body_len == 2, "incomplete HTTP response");
    p->done = 1;
    return 0;
}

static void setup_http(Peer *s) {
    if (s->http) return;
    ngtcp2_conn *conn = s->quic;
    nghttp3_callbacks callbacks = {.end_headers = request_headers};
    if (!s->run->server) {
        callbacks.recv_header = response_header;
        callbacks.recv_data = body_data;
        callbacks.end_stream = end_response;
    }
    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    int64_t ctrl, encoder, decoder;
    int rv = s->run->server ? nghttp3_conn_server_new(&s->http, &callbacks, &settings, NULL, s)
                            : nghttp3_conn_client_new(&s->http, &callbacks, &settings, NULL, s);
    check(rv == 0 &&
          ngtcp2_conn_open_uni_stream(conn, &ctrl, NULL) == 0 &&
          ngtcp2_conn_open_uni_stream(conn, &encoder, NULL) == 0 &&
          ngtcp2_conn_open_uni_stream(conn, &decoder, NULL) == 0 &&
          nghttp3_conn_bind_control_stream(s->http, ctrl) == 0 &&
          nghttp3_conn_bind_qpack_streams(s->http, encoder, decoder) == 0, "bind HTTP/3 streams");
    if (s->run->server) {
        nghttp3_conn_set_max_client_streams_bidi(s->http, 16);
        return;
    }
    const char *path = s->run->index && scenario(s->run, "deny") ? "/deny" : "/allow";
    nghttp3_nv headers[] = {
        {.name=(uint8_t *)":method", .namelen=7, .value=(uint8_t *)"GET", .valuelen=3},
        {.name=(uint8_t *)":scheme", .namelen=7, .value=(uint8_t *)"https", .valuelen=5},
        {.name=(uint8_t *)":authority", .namelen=10, .value=(uint8_t *)"localhost", .valuelen=9},
        {.name=(uint8_t *)":path", .namelen=5, .value=(uint8_t *)path, .valuelen=strlen(path)}
    };
    int64_t stream;
    check(ngtcp2_conn_open_bidi_stream(conn, &stream, NULL) == 0 &&
          nghttp3_conn_submit_request(s->http, stream, headers, 4, NULL, NULL) == 0, "submit GET");
}

static int handshake_done(ngtcp2_conn *conn, void *user) {
    Peer *p = user;
    if (p->attempted && SSL_get_early_data_status(p->ssl) != SSL_EARLY_DATA_ACCEPTED) {
        check(ngtcp2_conn_tls_early_data_rejected(conn) == 0, "reset rejected early streams");
        nghttp3_conn_del(p->http);
        p->http = NULL;
    }
    p->handshake = 1;
    setup_http(p);
    return 0;
}

static int stream_data(ngtcp2_conn *conn, uint32_t flags, int64_t stream, uint64_t offset,
                       const uint8_t *data, size_t size, void *user, void *stream_user) {
    (void)offset; (void)stream_user;
    Peer *s = user;
    setup_http(s);
    s->early_frame = (flags & NGTCP2_STREAM_DATA_FLAG_0RTT) != 0;
    nghttp3_ssize n = nghttp3_conn_read_stream2(s->http, stream, data, size,
                                                 (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0, now());
    check(n >= 0, nghttp3_strerror((int)n));
    ngtcp2_conn_extend_max_stream_offset(conn, stream, (uint64_t)n);
    ngtcp2_conn_extend_max_offset(conn, (uint64_t)n);
    return 0;
}

static int save_ticket(SSL *ssl, SSL_SESSION *session) {
    ngtcp2_crypto_conn_ref *ref = SSL_get_app_data(ssl);
    Peer *p = ref->user_data;
    Run *r = p->run;
    if (r->index == 0) {
        check(SSL_SESSION_get_max_early_data(session) ==
              (scenario(r, "default") ? 0 : UINT32_MAX), "ticket early data limit");
        SSL_SESSION_free(r->ticket);
        r->ticket = SSL_SESSION_dup(session);
        check(r->ticket != NULL, "save ticket");
        ngtcp2_ssize n = ngtcp2_conn_encode_0rtt_transport_params2(p->quic, r->params, sizeof(r->params));
        check(n > 0, "save transport parameters");
        r->params_len = (size_t)n;
    }
    return 0;
}

static SSL_TICKET_RETURN ignore_ticket(SSL *ssl, SSL_SESSION *session, const unsigned char *name,
                                        size_t len, SSL_TICKET_STATUS status, void *arg) {
    (void)ssl; (void)session; (void)name; (void)len; (void)status; (void)arg;
    return SSL_TICKET_RETURN_IGNORE_RENEW;
}

static void configure(Run *r, const char *dir) {
    r->ctx = SSL_CTX_new(r->server ? TLS_server_method() : TLS_client_method());
    check(r->ctx && SSL_CTX_set_min_proto_version(r->ctx, TLS1_3_VERSION), "TLS context");
    char file[4096];
    snprintf(file, sizeof(file), "%s/root.pem", dir);
    check(SSL_CTX_load_verify_locations(r->ctx, file, NULL), "load root");
    if (r->server || scenario(r, "mtls")) {
        const char *identity = r->server ? "server" : "client";
        snprintf(file, sizeof(file), "%s/%s.pem", dir, identity);
        check(SSL_CTX_use_certificate_chain_file(r->ctx, file), "load certificate");
        snprintf(file, sizeof(file), "%s/%s-key.pem", dir, identity);
        check(SSL_CTX_use_PrivateKey_file(r->ctx, file, SSL_FILETYPE_PEM), "load key");
    }
    if (r->server) {
        SSL_CTX_set_alpn_select_cb(r->ctx, select_h3, NULL);
        check(SSL_CTX_set_max_early_data(r->ctx, scenario(r, "default") ? 0 : UINT32_MAX),
              "set ticket early data limit");
        SSL_CTX_set_options(r->ctx, SSL_OP_NO_ANTI_REPLAY);
        check(SSL_CTX_set_session_id_context(r->ctx, (const unsigned char *)"h3", 2), "session context");
        if (scenario(r, "reject"))
            check(SSL_CTX_set_session_ticket_cb(r->ctx, NULL, ignore_ticket, NULL), "ticket policy");
        if (scenario(r, "mtls"))
            SSL_CTX_set_verify(r->ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    } else {
        SSL_CTX_set_verify(r->ctx, SSL_VERIFY_PEER, NULL);
        SSL_CTX_set_session_cache_mode(r->ctx, SSL_SESS_CACHE_CLIENT);
        SSL_CTX_sess_set_new_cb(r->ctx, save_ticket);
    }
}

static void start(Peer *p, const ngtcp2_pkt_hd *hd, const ngtcp2_cid *original) {
    Run *r = p->run;
    ngtcp2_callbacks cb = {
        .client_initial = ngtcp2_crypto_client_initial_cb, .recv_retry = ngtcp2_crypto_recv_retry_cb,
        .recv_client_initial = ngtcp2_crypto_recv_client_initial_cb, .recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb,
        .encrypt = ngtcp2_crypto_encrypt_cb, .decrypt = ngtcp2_crypto_decrypt_cb, .hp_mask = ngtcp2_crypto_hp_mask_cb,
        .update_key = ngtcp2_crypto_update_key_cb, .delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb,
        .delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb,
        .get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb,
        .rand = random_bytes, .get_new_connection_id2 = new_cid, .recv_stream_data = stream_data,
        .handshake_completed = handshake_done
    };
    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = now();
    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_streams_uni = params.initial_max_streams_bidi = 16;
    params.initial_max_stream_data_bidi_remote = params.initial_max_stream_data_bidi_local =
        params.initial_max_stream_data_uni = 65536;
    params.initial_max_data = 1 << 20;
    ngtcp2_cid scid = {.datalen = !r->server && scenario(r, "zero") ? 0 : 8};
    random_bytes(scid.data, scid.datalen, NULL);
    p->scid = scid;
    ngtcp2_path path = {.local = {(void *)&r->local, sizeof(r->local)},
                        .remote = {(void *)&p->remote, sizeof(p->remote)}};
    if (hd) {
        params.original_dcid_present = 1;
        params.original_dcid = original ? *original : hd->dcid;
        p->initial = hd->dcid;
        if (original) {
            params.retry_scid_present = 1;
            params.retry_scid = hd->dcid;
            settings.token_type = NGTCP2_TOKEN_TYPE_RETRY;
            settings.token = hd->token;
            settings.tokenlen = hd->tokenlen;
        }
        check(ngtcp2_conn_server_new(&p->quic, &hd->scid, &scid, &path, hd->version,
                                     &cb, &settings, &params, NULL, p) == 0, "server connection");
    } else {
        p->initial.datalen = 8;
        random_bytes(p->initial.data, 8, NULL);
        check(ngtcp2_conn_client_new(&p->quic, &p->initial, &scid, &path, NGTCP2_PROTO_VER_V1,
                                    &cb, &settings, &params, NULL, p) == 0, "client connection");
    }
    p->ssl = SSL_new(r->ctx);
    check(p->ssl && ngtcp2_crypto_ossl_ctx_new(&p->crypto, p->ssl) == 0, "TLS session");
    p->ref = (ngtcp2_crypto_conn_ref){.get_conn = get_conn, .user_data = p};
    SSL_set_app_data(p->ssl, &p->ref);
    ngtcp2_conn_set_tls_native_handle(p->quic, p->crypto);
    if (r->server) {
        check(ngtcp2_crypto_ossl_configure_server_session(p->ssl) == 0, "server TLS");
        SSL_set_accept_state(p->ssl);
        check(SSL_set_quic_tls_early_data_enabled(p->ssl, !scenario(r, "default")), "server early data");
    } else {
        static const unsigned char h3[] = {2, 'h', '3'};
        check(ngtcp2_crypto_ossl_configure_client_session(p->ssl) == 0 &&
              SSL_set_alpn_protos(p->ssl, h3, sizeof(h3)) == 0 &&
              SSL_set_tlsext_host_name(p->ssl, "localhost") && SSL_set1_dnsname(p->ssl, "localhost"), "client TLS");
        SSL_set_connect_state(p->ssl);
        if (r->index) {
            SSL_SESSION *copy = SSL_SESSION_dup(r->ticket);
            check(copy && SSL_set_session(p->ssl, copy), "load ticket");
            SSL_SESSION_free(copy);
            if (!scenario(r, "default")) {
                check(SSL_set_quic_tls_early_data_enabled(p->ssl, 1) &&
                      !ngtcp2_conn_decode_and_set_0rtt_transport_params(p->quic, r->params, r->params_len),
                      "restore early data parameters");
                p->attempted = 1;
                setup_http(p);
            }
        }
    }
}

static void send_packet(Run *r, const struct sockaddr_in *to, const uint8_t *data, size_t len) {
    check(sendto(r->fd, data, len, 0, (const void *)to, sizeof(*to)) == (ssize_t)len, "send UDP");
}
static void flush(Peer *s) {
    for (;;) {
        int64_t stream = -1;
        int fin = 0;
        nghttp3_vec http_vec[8];
        ngtcp2_vec vec[8];
        nghttp3_ssize count = s->http ? nghttp3_conn_writev_stream(s->http, &stream, &fin, http_vec, 8) : 0;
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
        send_packet(s->run, &s->remote, buf, (size_t)n);
        ngtcp2_conn_update_pkt_tx_time(s->quic, ts);
    }
}

static void process(Peer *p, const uint8_t *buf, size_t len) {
    ngtcp2_path path = {.local = {(void *)&p->run->local, sizeof(p->run->local)},
                        .remote = {(void *)&p->remote, sizeof(p->remote)}};
    int rv = ngtcp2_conn_read_pkt(p->quic, &path, NULL, buf, len, now());
    if (rv == NGTCP2_ERR_DRAINING) p->draining = 1;
    else check(rv == 0, ngtcp2_strerror(rv));
}

static void service(Peer *p) {
    if (p->draining) return;
    if (ngtcp2_conn_get_expiry2(p->quic) <= now())
        check(ngtcp2_conn_handle_expiry(p->quic, now()) == 0, "QUIC timer");
    flush(p);
}

static void verify(Peer *p, int index) {
    Run *r = p->run;
    int resumed = index && !scenario(r, "reject") && !scenario(r, "large") && !scenario(r, "large-retry");
    int early = resumed && index == 1 && !scenario(r, "default") && !scenario(r, "surf-default");
    check(p->handshake && SSL_session_reused(p->ssl) == resumed, "unexpected session resumption");
    check((SSL_get_early_data_status(p->ssl) == SSL_EARLY_DATA_ACCEPTED) == early, "unexpected early acceptance");
    if (r->server) check(p->requests == 1 && p->early_requests == early, "unexpected early or total request count");
    else check(p->done, "missing response");
}

static void destroy(Peer *p) {
    SSL_set_shutdown(p->ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
    nghttp3_conn_del(p->http);
    SSL_free(p->ssl);
    ngtcp2_crypto_ossl_ctx_del(p->crypto);
    ngtcp2_conn_del(p->quic);
}

static ssize_t receive(Run *r, struct sockaddr_in *remote, uint8_t *buf, size_t len) {
    struct pollfd fd = {r->fd, POLLIN, 0};
    int rv = poll(&fd, 1, 2);
    if (rv < 0 && errno == EINTR) return 0;
    check(rv >= 0, "poll UDP");
    if (!rv) return 0;
    socklen_t addrlen = sizeof(*remote);
    ssize_t n = recvfrom(r->fd, buf, len, 0, (void *)remote, &addrlen);
    check(n > 0, "receive UDP");
    return n;
}

static void client(Run *r, int port) {
    int connections = scenario(r, "replay") ? 3 : 2;
    for (r->index = 0; r->index < connections; ++r->index) {
        r->fd = listen_udp(&r->local);
        Peer p = {.run=r, .remote={.sin_family=AF_INET, .sin_port=htons((uint16_t)port),
                                    .sin_addr.s_addr=htonl(INADDR_LOOPBACK)}};
        start(&p, NULL, NULL);
        uint8_t buf[65536];
        ngtcp2_tstamp deadline = now() + 10 * NGTCP2_SECONDS;
        while (now() < deadline && !p.draining && !(p.done && p.handshake && r->ticket)) {
            service(&p);
            struct sockaddr_in from;
            ssize_t n = receive(r, &from, buf, sizeof(buf));
            if (n && from.sin_port == p.remote.sin_port && from.sin_addr.s_addr == p.remote.sin_addr.s_addr)
                process(&p, buf, (size_t)n);
        }
        verify(&p, r->index);
        check(r->ticket != NULL, "missing session ticket");
        ngtcp2_ccerr reason;
        ngtcp2_ccerr_default(&reason);
        ngtcp2_ssize n = ngtcp2_conn_write_connection_close(p.quic, NULL, NULL, buf, 1500, &reason, now());
        if (n > 0) send_packet(r, &p.remote, buf, (size_t)n);
        destroy(&p);
        close(r->fd);
    }
}

static void send_retry(Run *r, const ngtcp2_pkt_hd *hd, struct sockaddr_in *remote) {
    ngtcp2_cid cid = {.datalen=8};
    random_bytes(cid.data, 8, NULL);
    uint8_t token[NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN2], buf[1500];
    ngtcp2_ssize len = ngtcp2_crypto_generate_retry_token2(token, r->secret, sizeof(r->secret),
        hd->version, (void *)remote, sizeof(*remote), &cid, &hd->dcid, now());
    check(len > 0, "create Retry token");
    len = ngtcp2_crypto_write_retry(buf, sizeof(buf), hd->version, &hd->scid, &cid, &hd->dcid, token, (size_t)len);
    check(len > 0, "create Retry packet");
    send_packet(r, remote, buf, (size_t)len);
}

static void server(Run *r) {
    Peer peers[2] = {0};
    int count = 0;
    r->fd = listen_udp(&r->local);
    random_bytes(r->secret, sizeof(r->secret), NULL);
    printf("READY 127.0.0.1:%u\n", ntohs(r->local.sin_port));
    fflush(stdout);
    ngtcp2_tstamp deadline = now() + 20 * NGTCP2_SECONDS, finish = 0;
    while (now() < deadline && (!finish || now() < finish)) {
        uint8_t buf[65536];
        struct sockaddr_in from;
        ssize_t n = receive(r, &from, buf, sizeof(buf));
        if (n) {
            ngtcp2_pkt_hd hd;
            int initial = ngtcp2_accept(&hd, buf, (size_t)n) == 0;
            Peer *p = NULL;
            for (int i = count - 1; i >= 0; --i) {
                if (peers[i].remote.sin_port == from.sin_port && peers[i].remote.sin_addr.s_addr == from.sin_addr.s_addr &&
                    (!initial || ngtcp2_cid_eq(&peers[i].initial, &hd.dcid) || ngtcp2_cid_eq(&peers[i].scid, &hd.dcid))) {
                    p = &peers[i];
                    break;
                }
            }
            if (!p && initial) {
                ngtcp2_cid original, *odcid = NULL;
                if (scenario(r, "retry") || scenario(r, "large-retry")) {
                    if (!hd.tokenlen) {
                        send_retry(r, &hd, &from);
                        continue;
                    }
                    check(!ngtcp2_crypto_verify_retry_token2(&original, hd.token, hd.tokenlen, r->secret,
                        sizeof(r->secret), hd.version, (void *)&from, sizeof(from), &hd.dcid,
                        20 * NGTCP2_SECONDS, now()), "verify Retry token");
                    odcid = &original;
                }
                check(count < 2, "extra connection");
                p = &peers[count++];
                p->run = r;
                p->remote = from;
                start(p, &hd, odcid);
            }
            if (p && !p->draining) process(p, buf, (size_t)n);
        }
        for (int i = 0; i < count; ++i) service(&peers[i]);
        if (!finish && count == 2 && peers[1].handshake && peers[1].requests)
            finish = now() + 200 * NGTCP2_MILLISECONDS;
    }
    check(count == 2, "expected two connections");
    for (int i = 0; i < count; ++i) {
        verify(&peers[i], i);
        destroy(&peers[i]);
    }
    close(r->fd);
}

int main(int argc, char **argv) {
    check(argc >= 4 && (!strcmp(argv[1], "server") || !strcmp(argv[1], "client")),
          "usage: peer server|client --fixtures DIR [--port N] [--scenario S]");
    Run run = {.server=!strcmp(argv[1], "server"), .scenario="accepted"};
    const char *fixtures = NULL;
    int port = 0;
    for (int i = 2; i < argc; i += 2) {
        check(i+1 < argc, "missing option argument");
        if (!strcmp(argv[i], "--fixtures")) fixtures = argv[i+1];
        else if (!strcmp(argv[i], "--port")) port = atoi(argv[i+1]);
        else if (!strcmp(argv[i], "--scenario")) run.scenario = argv[i+1];
        else check(0, "unknown option");
    }
    check(fixtures && (run.server || (port > 0 && port <= 65535)), "expected fixtures and client port");
    configure(&run, fixtures);
    if (run.server) server(&run);
    else client(&run, port);
    SSL_SESSION_free(run.ticket);
    SSL_CTX_free(run.ctx);
    printf("PASS c-peer-%s %s\n", argv[1], run.scenario);
    return 0;
}
