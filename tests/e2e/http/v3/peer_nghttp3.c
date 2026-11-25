/* Independent QPACK peer: libnghttp3, not this package. No QUIC handshake. */
#include <nghttp3/nghttp3.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_FIELDS 16
#define MAX_NAME 256
#define MAX_VALUE 2048
#define MAX_WIRE 8192

static int hex_nibble(int c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

static int parse_hex(const char *text, uint8_t *dst, size_t cap, size_t *out) {
	size_t len;
	size_t i;
	if (text[0] == '-' && text[1] == '\0') {
		*out = 0;
		return 0;
	}
	len = strlen(text);
	if ((len % 2) != 0 || len / 2 > cap) return -1;
	for (i = 0; i < len; i += 2) {
		int hi = hex_nibble((unsigned char)text[i]);
		int lo = hex_nibble((unsigned char)text[i + 1]);
		if (hi < 0 || lo < 0) return -1;
		dst[i / 2] = (uint8_t)((hi << 4) | lo);
	}
	*out = len / 2;
	return 0;
}

static void print_hex(const uint8_t *src, size_t len) {
	size_t i;
	if (len == 0) {
		fputs("-", stdout);
		return;
	}
	for (i = 0; i < len; i++) fprintf(stdout, "%02x", src[i]);
}

static int fail(const char *what, int err) {
	if (err < 0) fprintf(stderr, "%s: %s\n", what, nghttp3_strerror(err));
	else fprintf(stderr, "%s\n", what);
	return 1;
}

static int cmd_version(void) {
	const nghttp3_info *info = nghttp3_version(0);
	if (info == NULL || info->version_str == NULL) return fail("nghttp3_version", 0);
	puts(info->version_str);
	return 0;
}

static int cmd_encode(int argc, char **argv) {
	size_t capacity;
	size_t blocked;
	int64_t stream_id;
	int pairs;
	int i;
	nghttp3_nv nva[MAX_FIELDS];
	nghttp3_qpack_encoder *encoder = NULL;
	nghttp3_buf prefix, block, encstream;
	const nghttp3_mem *mem = nghttp3_mem_default();
	uint8_t section[MAX_WIRE];
	size_t prefix_len;
	size_t block_len;
	size_t enc_len;
	int rv;

	if (argc < 7) return fail("encode args", 0);
	capacity = (size_t)strtoull(argv[2], NULL, 10);
	blocked = (size_t)strtoull(argv[3], NULL, 10);
	stream_id = (int64_t)strtoll(argv[4], NULL, 10);
	pairs = argc - 5;
	if ((pairs % 2) != 0 || pairs / 2 > MAX_FIELDS) return fail("encode fields", 0);
	memset(nva, 0, sizeof(nva));
	for (i = 0; i < pairs / 2; i++) {
		nva[i].name = (const uint8_t *)argv[5 + i * 2];
		nva[i].value = (const uint8_t *)argv[6 + i * 2];
		nva[i].namelen = strlen(argv[5 + i * 2]);
		nva[i].valuelen = strlen(argv[6 + i * 2]);
		nva[i].flags = NGHTTP3_NV_FLAG_NO_COPY_NAME | NGHTTP3_NV_FLAG_NO_COPY_VALUE |
		               NGHTTP3_NV_FLAG_TRY_INDEX;
		if (nva[i].namelen == 0 || nva[i].namelen > MAX_NAME || nva[i].valuelen > MAX_VALUE) {
			return fail("encode field length", 0);
		}
	}
	rv = nghttp3_qpack_encoder_new(&encoder, capacity, mem);
	if (rv != 0) return fail("encoder_new", rv);
	nghttp3_qpack_encoder_set_max_dtable_capacity(encoder, capacity);
	nghttp3_qpack_encoder_set_max_blocked_streams(encoder, blocked);
	nghttp3_qpack_encoder_set_indexing_strat(encoder, NGHTTP3_QPACK_INDEXING_STRAT_EAGER);
	nghttp3_buf_init(&prefix);
	nghttp3_buf_init(&block);
	nghttp3_buf_init(&encstream);
	rv = nghttp3_qpack_encoder_encode(encoder, &prefix, &block, &encstream, stream_id, nva,
	                                  (size_t)(pairs / 2));
	if (rv != 0) {
		nghttp3_qpack_encoder_del(encoder);
		return fail("encoder_encode", rv);
	}
	prefix_len = nghttp3_buf_len(&prefix);
	block_len = nghttp3_buf_len(&block);
	enc_len = nghttp3_buf_len(&encstream);
	if (prefix_len + block_len > sizeof(section)) {
		nghttp3_buf_free(&prefix, mem);
		nghttp3_buf_free(&block, mem);
		nghttp3_buf_free(&encstream, mem);
		nghttp3_qpack_encoder_del(encoder);
		return fail("section overflow", 0);
	}
	if (prefix_len > 0) memcpy(section, prefix.pos, prefix_len);
	if (block_len > 0) memcpy(section + prefix_len, block.pos, block_len);
	fputs("E ", stdout);
	print_hex(encstream.pos, enc_len);
	fputs("\nB ", stdout);
	print_hex(section, prefix_len + block_len);
	fputc('\n', stdout);
	nghttp3_buf_free(&prefix, mem);
	nghttp3_buf_free(&block, mem);
	nghttp3_buf_free(&encstream, mem);
	nghttp3_qpack_encoder_del(encoder);
	return 0;
}

static int read_encoder(nghttp3_qpack_decoder *decoder, const uint8_t *src, size_t len) {
	while (len > 0) {
		nghttp3_ssize n = nghttp3_qpack_decoder_read_encoder(decoder, src, len);
		if (n < 0) return fail("read_encoder", (int)n);
		if (n == 0) return fail("read_encoder stall", 0);
		src += (size_t)n;
		len -= (size_t)n;
	}
	return 0;
}

static int cmd_decode(int argc, char **argv) {
	size_t capacity;
	size_t blocked;
	int64_t stream_id;
	uint8_t encoder_bytes[MAX_WIRE];
	uint8_t block_bytes[MAX_WIRE];
	size_t encoder_len = 0;
	size_t block_len = 0;
	const nghttp3_mem *mem = nghttp3_mem_default();
	nghttp3_qpack_decoder *decoder = NULL;
	nghttp3_qpack_stream_context *sctx = NULL;
	const uint8_t *cursor;
	size_t left;
	int rv;
	int saw_final = 0;

	if (argc != 7) return fail("decode args", 0);
	capacity = (size_t)strtoull(argv[2], NULL, 10);
	blocked = (size_t)strtoull(argv[3], NULL, 10);
	stream_id = (int64_t)strtoll(argv[4], NULL, 10);
	if (parse_hex(argv[5], encoder_bytes, sizeof(encoder_bytes), &encoder_len) != 0) {
		return fail("encoder hex", 0);
	}
	if (parse_hex(argv[6], block_bytes, sizeof(block_bytes), &block_len) != 0) {
		return fail("block hex", 0);
	}
	rv = nghttp3_qpack_decoder_new(&decoder, capacity, blocked, mem);
	if (rv != 0) return fail("decoder_new", rv);
	rv = nghttp3_qpack_stream_context_new(&sctx, stream_id, mem);
	if (rv != 0) {
		nghttp3_qpack_decoder_del(decoder);
		return fail("stream_context_new", rv);
	}
	if (read_encoder(decoder, encoder_bytes, encoder_len) != 0) {
		nghttp3_qpack_stream_context_del(sctx);
		nghttp3_qpack_decoder_del(decoder);
		return 1;
	}
	cursor = block_bytes;
	left = block_len;
	for (;;) {
		uint8_t flags = NGHTTP3_QPACK_DECODE_FLAG_NONE;
		nghttp3_qpack_nv nv;
		nghttp3_ssize n;
		memset(&nv, 0, sizeof(nv));
		n = nghttp3_qpack_decoder_read_request(decoder, sctx, &nv, &flags, cursor, left, 1);
		if (n < 0) {
			nghttp3_qpack_stream_context_del(sctx);
			nghttp3_qpack_decoder_del(decoder);
			return fail("read_request", (int)n);
		}
		if ((flags & NGHTTP3_QPACK_DECODE_FLAG_EMIT) != 0) {
			nghttp3_vec name = nghttp3_rcbuf_get_buf(nv.name);
			nghttp3_vec value = nghttp3_rcbuf_get_buf(nv.value);
			fputs("F ", stdout);
			print_hex(name.base, name.len);
			fputc(' ', stdout);
			print_hex(value.base, value.len);
			fputc('\n', stdout);
			nghttp3_rcbuf_decref(nv.name);
			nghttp3_rcbuf_decref(nv.value);
		}
		if ((flags & NGHTTP3_QPACK_DECODE_FLAG_BLOCKED) != 0) {
			nghttp3_qpack_stream_context_del(sctx);
			nghttp3_qpack_decoder_del(decoder);
			return fail("blocked", 0);
		}
		if ((size_t)n > left) {
			nghttp3_qpack_stream_context_del(sctx);
			nghttp3_qpack_decoder_del(decoder);
			return fail("read_request overrun", 0);
		}
		cursor += (size_t)n;
		left -= (size_t)n;
		if ((flags & NGHTTP3_QPACK_DECODE_FLAG_FINAL) != 0) {
			saw_final = 1;
			break;
		}
		if (n == 0) {
			nghttp3_qpack_stream_context_del(sctx);
			nghttp3_qpack_decoder_del(decoder);
			return fail("read_request stall", 0);
		}
	}
	nghttp3_qpack_stream_context_del(sctx);
	nghttp3_qpack_decoder_del(decoder);
	if (!saw_final || left != 0) return fail("truncated section", 0);
	puts("OK");
	return 0;
}

int main(int argc, char **argv) {
	if (argc < 2) return fail("usage", 0);
	if (strcmp(argv[1], "version") == 0) return cmd_version();
	if (strcmp(argv[1], "encode") == 0) return cmd_encode(argc, argv);
	if (strcmp(argv[1], "decode") == 0) return cmd_decode(argc, argv);
	return fail("usage", 0);
}
