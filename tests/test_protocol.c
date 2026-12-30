/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/protocol.h"
#include "test_util.h"

#include <limits.h>
#include <stdlib.h>

static void test_err_names_and_validators(void) {
    char id63[64];
    char id64[65];
    char op31[32];
    char op32[33];
    uint8_t be[4];

    CHECK(strcmp(opslet_err_name(OPSLET_ERR_OK), "OK") == 0);
    CHECK(strcmp(opslet_err_name(OPSLET_ERR_BAD_REQUEST), "BAD_REQUEST") == 0);
    CHECK(strcmp(opslet_err_name(OPSLET_ERR_UNAUTHORIZED), "UNAUTHORIZED") == 0);
    CHECK(strcmp(opslet_err_name(OPSLET_ERR_FORBIDDEN), "FORBIDDEN") == 0);
    CHECK(strcmp(opslet_err_name(OPSLET_ERR_NOT_FOUND), "NOT_FOUND") == 0);
    CHECK(strcmp(opslet_err_name(OPSLET_ERR_TIMEOUT), "TIMEOUT") == 0);
    CHECK(strcmp(opslet_err_name(OPSLET_ERR_CONFLICT), "CONFLICT") == 0);
    CHECK(strcmp(opslet_err_name(OPSLET_ERR_BUSY), "BUSY") == 0);
    CHECK(strcmp(opslet_err_name(OPSLET_ERR_CHECKSUM_MISMATCH), "CHECKSUM_MISMATCH") == 0);
    CHECK(strcmp(opslet_err_name(OPSLET_ERR_INTERNAL_ERROR), "INTERNAL_ERROR") == 0);
    CHECK(strcmp(opslet_err_name(OPSLET_ERR_NOT_SUPPORTED), "NOT_SUPPORTED") == 0);
    CHECK(strcmp(opslet_err_name(9999), "UNKNOWN") == 0);

    /* Big-endian helpers & payload discriminators */
    opslet_put_u32be(be, 0x12345678u);
    CHECK(be[0] == 0x12u && be[1] == 0x34u && be[2] == 0x56u && be[3] == 0x78u);
    CHECK_U64_EQ(opslet_get_u32be(be), 0x12345678u);
    CHECK(opslet_is_binary_frame((const uint8_t *) "O", 1u));
    CHECK(!opslet_is_binary_frame((const uint8_t *) "{", 1u));
    CHECK(!opslet_is_binary_frame(NULL, 1u));
    CHECK(opslet_is_json_envelope((const uint8_t *) " \t\r\n{}", 6u));
    CHECK(!opslet_is_json_envelope((const uint8_t *) "   []", 5u));
    CHECK(!opslet_is_json_envelope(NULL, 1u));

    /* opslet_id_valid: 1..63 printable non-space ASCII [0x21..0x7E] */
    memset(id63, 'i', 63);
    id63[63] = '\0';
    memset(id64, 'i', 64);
    id64[64] = '\0';
    CHECK(opslet_id_valid("a", 1u));
    CHECK(opslet_id_valid(id63, 63u));
    CHECK(!opslet_id_valid(NULL, 1u));
    CHECK(!opslet_id_valid("", 0u));
    CHECK(!opslet_id_valid(id64, 64u));
    CHECK(!opslet_id_valid("a b", 3u));
    CHECK(!opslet_id_valid("a\x1f" "b", 3u));
    CHECK(!opslet_id_valid("a\x7f" "b", 3u));

    /* opslet_op_valid: 3..31 <domain>.<action> */
    memset(op31, 'a', 31);
    op31[15] = '.';
    op31[31] = '\0';
    memset(op32, 'a', 32);
    op32[15] = '.';
    op32[32] = '\0';
    CHECK(opslet_op_valid("a.b", 3u));
    CHECK(opslet_op_valid("sys.ping", 8u));
    CHECK(opslet_op_valid("exec.run_v2-ok", 14u));
    CHECK(opslet_op_valid(op31, 31u));
    CHECK(!opslet_op_valid(NULL, 3u));
    CHECK(!opslet_op_valid("ab", 2u));
    CHECK(!opslet_op_valid(op32, 32u));
    CHECK(!opslet_op_valid("nodot", 5u));
    CHECK(!opslet_op_valid(".lead", 5u));
    CHECK(!opslet_op_valid("trail.", 6u));
    CHECK(!opslet_op_valid("a..b", 4u));
    CHECK(!opslet_op_valid("sys.ping!", 9u));
}

static void test_binary_frame_codec(void) {
    opslet_frame_hdr_t hdr;
    opslet_frame_hdr_t dec_hdr;
    opslet_frame_view_t view;
    uint8_t hdr_buf[OPSLET_FRAME_HDR_SIZE];
    uint8_t frame_buf[256];
    size_t written = 0u;

    /* Valid header & frame round-trip */
    hdr.ver = OPSLET_PROTO_VER;
    hdr.flags = (uint8_t) (OPSLET_FLAG_EOF | OPSLET_FLAG_ACK | OPSLET_FLAG_ERR);
    hdr.kind = (uint8_t) OPSLET_KIND_STDOUT;
    hdr.stream_id = 0x01020304u;
    hdr.seq = 42u;
    hdr.len = 5u;

    CHECK_INT_EQ(opslet_frame_encode(&hdr, "hello", frame_buf, sizeof(frame_buf), &written), OPSLET_OK);
    CHECK_U64_EQ(written, OPSLET_FRAME_HDR_SIZE + 5u);
    /* Reserved byte 3 ignored on receive */
    frame_buf[3] = 0xAAu;
    CHECK_INT_EQ(opslet_frame_decode_one(frame_buf, written, &view), OPSLET_OK);
    CHECK_INT_EQ(view.hdr.ver, OPSLET_PROTO_VER);
    CHECK_INT_EQ(view.hdr.flags, hdr.flags);
    CHECK_INT_EQ(view.hdr.kind, OPSLET_KIND_STDOUT);
    CHECK_U64_EQ(view.hdr.stream_id, 0x01020304u);
    CHECK_U64_EQ(view.hdr.seq, 42u);
    CHECK_U64_EQ(view.hdr.len, 5u);
    CHECK(view.payload != NULL && memcmp(view.payload, "hello", 5u) == 0);

    /* Zero-length frame (FILE_ACK) */
    hdr.flags = (uint8_t) OPSLET_FLAG_ACK;
    hdr.kind = (uint8_t) OPSLET_KIND_FILE_ACK;
    hdr.len = 0u;
    CHECK_INT_EQ(opslet_frame_encode(&hdr, NULL, frame_buf, sizeof(frame_buf), &written), OPSLET_OK);
    CHECK_U64_EQ(written, OPSLET_FRAME_HDR_SIZE);
    CHECK_INT_EQ(opslet_frame_decode_one(frame_buf, written, &view), OPSLET_OK);
    CHECK(view.payload == NULL && view.hdr.len == 0u);

    /* Max payload boundary (65536B) and +1 overflow */
    {
        uint8_t *big_payload = (uint8_t *) malloc(OPSLET_MAX_FRAME_PAYLOAD);
        uint8_t *big_frame = (uint8_t *) malloc(OPSLET_FRAME_HDR_SIZE + OPSLET_MAX_FRAME_PAYLOAD);
        CHECK(big_payload != NULL && big_frame != NULL);
        if (big_payload != NULL && big_frame != NULL) {
            memset(big_payload, 0x5Au, OPSLET_MAX_FRAME_PAYLOAD);
            hdr.flags = 0u;
            hdr.kind = (uint8_t) OPSLET_KIND_FILE_CHUNK;
            hdr.len = OPSLET_MAX_FRAME_PAYLOAD;
            CHECK_INT_EQ(opslet_frame_encode(&hdr, big_payload, big_frame,
                                             OPSLET_FRAME_HDR_SIZE + OPSLET_MAX_FRAME_PAYLOAD,
                                             &written), OPSLET_OK);
            CHECK_U64_EQ(written, OPSLET_FRAME_HDR_SIZE + OPSLET_MAX_FRAME_PAYLOAD);
            CHECK_INT_EQ(opslet_frame_decode_one(big_frame, written, &view), OPSLET_OK);
            CHECK_U64_EQ(view.hdr.len, OPSLET_MAX_FRAME_PAYLOAD);
            CHECK(view.payload[0] == 0x5Au && view.payload[OPSLET_MAX_FRAME_PAYLOAD - 1u] == 0x5Au);

            /* Truncated by 1 byte */
            CHECK_INT_EQ(opslet_frame_decode_one(big_frame, written - 1u, &view), OPSLET_E_TRUNCATED);
        }
        free(big_payload);
        free(big_frame);
    }

    /* Invalid headers on encode & decode */
    hdr.ver = OPSLET_PROTO_VER;
    hdr.flags = 0u;
    hdr.kind = (uint8_t) OPSLET_KIND_STDERR;
    hdr.stream_id = 1u;
    hdr.seq = 0u;
    hdr.len = OPSLET_MAX_FRAME_PAYLOAD + 1u;
    CHECK_INT_EQ(opslet_frame_encode_hdr(&hdr, hdr_buf), OPSLET_E_OVERFLOW);

    hdr.len = 4u;
    hdr.ver = 2u;
    CHECK_INT_EQ(opslet_frame_encode_hdr(&hdr, hdr_buf), OPSLET_E_VERSION);
    hdr.ver = OPSLET_PROTO_VER;
    hdr.flags = 0x08u;
    CHECK_INT_EQ(opslet_frame_encode_hdr(&hdr, hdr_buf), OPSLET_E_FLAGS);
    hdr.flags = 0u;
    hdr.kind = 0x00u;
    CHECK_INT_EQ(opslet_frame_encode_hdr(&hdr, hdr_buf), OPSLET_E_KIND);
    hdr.kind = 0x06u;
    CHECK_INT_EQ(opslet_frame_encode_hdr(&hdr, hdr_buf), OPSLET_E_KIND);
    hdr.kind = (uint8_t) OPSLET_KIND_STDIN;
    hdr.stream_id = 0u;
    CHECK_INT_EQ(opslet_frame_encode_hdr(&hdr, hdr_buf), OPSLET_E_INVAL);
    hdr.stream_id = 1u;
    hdr.kind = (uint8_t) OPSLET_KIND_FILE_ACK;
    hdr.len = 1u;
    CHECK_INT_EQ(opslet_frame_encode_hdr(&hdr, hdr_buf), OPSLET_E_INVAL);

    hdr.kind = (uint8_t) OPSLET_KIND_STDOUT;
    hdr.len = 4u;
    CHECK_INT_EQ(opslet_frame_encode(&hdr, NULL, frame_buf, sizeof(frame_buf), &written), OPSLET_E_INVAL);
    CHECK_INT_EQ(opslet_frame_encode(&hdr, "abcd", frame_buf, OPSLET_FRAME_HDR_SIZE + 3u, &written),
                 OPSLET_E_OVERFLOW);
    CHECK_INT_EQ(opslet_frame_encode(&hdr, "abcd", frame_buf, sizeof(frame_buf), &written), OPSLET_OK);

    /* Trailing byte rejected by decode_one */
    frame_buf[written] = 0x00u;
    CHECK_INT_EQ(opslet_frame_decode_one(frame_buf, written + 1u, &view), OPSLET_E_INVAL);
    /* Short header and bad magic */
    CHECK_INT_EQ(opslet_frame_decode_hdr(frame_buf, OPSLET_FRAME_HDR_SIZE - 1u, &dec_hdr), OPSLET_E_TRUNCATED);
    frame_buf[0] = 0x00u;
    CHECK_INT_EQ(opslet_frame_decode_hdr(frame_buf, OPSLET_FRAME_HDR_SIZE, &dec_hdr), OPSLET_E_MAGIC);

    /* Concatenated frames via opslet_frame_decode_next */
    {
        uint8_t batch[128];
        size_t pos = 0u;
        size_t n = 0u;
        size_t off = 0u;

        hdr.ver = OPSLET_PROTO_VER;
        hdr.flags = 0u;
        hdr.kind = (uint8_t) OPSLET_KIND_STDOUT;
        hdr.stream_id = 7u;
        hdr.seq = 1u;
        hdr.len = 3u;
        CHECK_INT_EQ(opslet_frame_encode(&hdr, "abc", batch + pos, sizeof(batch) - pos, &n), OPSLET_OK);
        pos += n;

        hdr.kind = (uint8_t) OPSLET_KIND_FILE_ACK;
        hdr.seq = 2u;
        hdr.len = 0u;
        CHECK_INT_EQ(opslet_frame_encode(&hdr, NULL, batch + pos, sizeof(batch) - pos, &n), OPSLET_OK);
        pos += n;

        hdr.kind = (uint8_t) OPSLET_KIND_STDERR;
        hdr.flags = (uint8_t) OPSLET_FLAG_EOF;
        hdr.seq = 3u;
        hdr.len = 2u;
        CHECK_INT_EQ(opslet_frame_encode(&hdr, "xy", batch + pos, sizeof(batch) - pos, &n), OPSLET_OK);
        pos += n;

        CHECK_INT_EQ(opslet_frame_decode_next(batch, pos, &off, &view), 1);
        CHECK_U64_EQ(view.hdr.seq, 1u);
        CHECK(view.hdr.len == 3u && memcmp(view.payload, "abc", 3u) == 0);

        CHECK_INT_EQ(opslet_frame_decode_next(batch, pos, &off, &view), 1);
        CHECK_U64_EQ(view.hdr.seq, 2u);
        CHECK(view.hdr.len == 0u && view.payload == NULL);

        CHECK_INT_EQ(opslet_frame_decode_next(batch, pos, &off, &view), 1);
        CHECK_U64_EQ(view.hdr.seq, 3u);
        CHECK(view.hdr.len == 2u && memcmp(view.payload, "xy", 2u) == 0);

        CHECK_INT_EQ(opslet_frame_decode_next(batch, pos, &off, &view), 0);
        CHECK_U64_EQ(off, pos);

        /* Truncated trailing frame */
        off = 0u;
        CHECK_INT_EQ(opslet_frame_decode_next(batch, pos - 1u, &off, &view), 1);
        CHECK_INT_EQ(opslet_frame_decode_next(batch, pos - 1u, &off, &view), 1);
        CHECK_INT_EQ(opslet_frame_decode_next(batch, pos - 1u, &off, &view), OPSLET_E_TRUNCATED);

        /* Offset out of range */
        off = pos + 1u;
        CHECK_INT_EQ(opslet_frame_decode_next(batch, pos, &off, &view), OPSLET_E_INVAL);
    }
}

static void test_json_escaping_and_jbuf(void) {
    char esc[64];
    size_t elen = 0u;
    const char raw[] = "a\"b\\c\b\f\n\r\t\x01\x1f";
    opslet_jbuf_t jb;
    char *s = NULL;
    size_t slen = 0u;

    CHECK_INT_EQ(opslet_json_escape_str(raw, sizeof(raw) - 1u, esc, sizeof(esc), &elen), OPSLET_OK);
    CHECK(strcmp(esc, "a\\\"b\\\\c\\b\\f\\n\\r\\t\\u0001\\u001f") == 0);
    CHECK_U64_EQ(elen, strlen(esc));

    /* Overflow reports required length and NUL-terminates output */
    esc[0] = 'X';
    CHECK_INT_EQ(opslet_json_escape_str(raw, sizeof(raw) - 1u, esc, elen, &elen), OPSLET_E_OVERFLOW);
    CHECK(esc[0] == '\0');
    CHECK_INT_EQ(opslet_json_escape_str(NULL, 1u, esc, sizeof(esc), &elen), OPSLET_E_INVAL);

    /* jbuf construction including INT64_MIN and UINT64_MAX */
    opslet_jbuf_init(&jb);
    CHECK_INT_EQ(opslet_jbuf_append_char(&jb, '{'), OPSLET_OK);
    CHECK_INT_EQ(opslet_jbuf_append_cstr(&jb, "\"min\":"), OPSLET_OK);
    CHECK_INT_EQ(opslet_jbuf_append_i64(&jb, INT64_MIN), OPSLET_OK);
    CHECK_INT_EQ(opslet_jbuf_append_cstr(&jb, ",\"max\":"), OPSLET_OK);
    CHECK_INT_EQ(opslet_jbuf_append_u64(&jb, UINT64_MAX), OPSLET_OK);
    CHECK_INT_EQ(opslet_jbuf_append_cstr(&jb, ",\"b\":"), OPSLET_OK);
    CHECK_INT_EQ(opslet_jbuf_append_bool(&jb, true), OPSLET_OK);
    CHECK_INT_EQ(opslet_jbuf_append_cstr(&jb, ",\"e\":"), OPSLET_OK);
    CHECK_INT_EQ(opslet_jbuf_append_json_cstr(&jb, NULL), OPSLET_OK);
    CHECK_INT_EQ(opslet_jbuf_append_char(&jb, '}'), OPSLET_OK);
    s = opslet_jbuf_detach(&jb, &slen);
    CHECK(s != NULL);
    if (s != NULL) {
        CHECK(strcmp(s, "{\"min\":-9223372036854775808,\"max\":18446744073709551615,\"b\":true,\"e\":\"\"}") == 0);
        CHECK_U64_EQ(slen, strlen(s));
        free(s);
    }

    /* Sticky error: append NULL cstr causes detach to clean up and return NULL */
    opslet_jbuf_init(&jb);
    CHECK_INT_EQ(opslet_jbuf_append_cstr(&jb, "ok"), OPSLET_OK);
    CHECK_INT_EQ(opslet_jbuf_append_cstr(&jb, NULL), OPSLET_E_INVAL);
    CHECK_INT_EQ(opslet_jbuf_append_char(&jb, '!'), OPSLET_E_INVAL);
    s = opslet_jbuf_detach(&jb, &slen);
    CHECK(s == NULL && slen == 0u);
}

static void test_json_sanitized_bytes(void) {
    opslet_jbuf_t jb;
    char *s = NULL;
    size_t slen = 0u;
    char parsed[128];

    /* Valid 1/2/3/4-byte UTF-8, DEL (0x7F), and JSON escapes preserved */
    {
        const char valid[] = "A\xC3\xA9\xE4\xB8\xAD\xF0\x9F\x98\x80\x7F\"\\\b\f\n\r\t\x01\x1F";
        opslet_jbuf_init(&jb);
        CHECK_INT_EQ(opslet_jbuf_append_cstr(&jb, "{\"v\":"), OPSLET_OK);
        CHECK_INT_EQ(opslet_jbuf_append_json_sanitized_bytes(&jb, valid, sizeof(valid) - 1u),
                     OPSLET_OK);
        CHECK_INT_EQ(opslet_jbuf_append_char(&jb, '}'), OPSLET_OK);
        s = opslet_jbuf_detach(&jb, &slen);
        CHECK(s != NULL);
        if (s != NULL) {
            CHECK(strcmp(s, "{\"v\":\"A\xC3\xA9\xE4\xB8\xAD\xF0\x9F\x98\x80\x7F\\\"\\\\\\b\\f\\n\\r\\t\\u0001\\u001f\"}") == 0);
            CHECK_INT_EQ(opslet_json_get_str(s, slen, "v", parsed, sizeof(parsed)), OPSLET_OK);
            CHECK(strcmp(parsed, valid) == 0);
            free(s);
        }
    }

    /* NUL (0x00), truncated UTF-8, invalid bytes, overlongs, surrogates, >U+10FFFF -> U+FFFD */
    {
        const unsigned char dirty[] = {
            'a', 0x00u, 'b',                  /* NUL */
            0xE4u, 0xB8u,                     /* truncated 3-byte UTF-8 */
            0xFFu, 0x80u,                     /* invalid standalone bytes */
            0xC0u, 0xAFu,                     /* overlong 2-byte */
            0xE0u, 0x80u, 0xAFu,              /* overlong 3-byte */
            0xEDu, 0xA0u, 0x80u,              /* UTF-16 surrogate U+D800 */
            0xF0u, 0x80u, 0x80u, 0xAFu,       /* overlong 4-byte */
            0xF4u, 0x90u, 0x80u, 0x80u,       /* > U+10FFFF */
            'Z'
        };
        /* Expected: 'a' + 1 FFFD + 'b' + 20 FFFDs + 'Z' */
        opslet_jbuf_init(&jb);
        CHECK_INT_EQ(opslet_jbuf_append_cstr(&jb, "{\"v\":"), OPSLET_OK);
        CHECK_INT_EQ(opslet_jbuf_append_json_sanitized_bytes(&jb, (const char *) dirty, sizeof(dirty)),
                     OPSLET_OK);
        CHECK_INT_EQ(opslet_jbuf_append_char(&jb, '}'), OPSLET_OK);
        s = opslet_jbuf_detach(&jb, &slen);
        CHECK(s != NULL);
        if (s != NULL) {
            CHECK(strstr(s, "\\u0000") == NULL);
            CHECK_INT_EQ(opslet_json_get_str(s, slen, "v", parsed, sizeof(parsed)), OPSLET_OK);
            CHECK(strcmp(parsed,
                         "a\xEF\xBF\xBD" "b"
                         "\xEF\xBF\xBD\xEF\xBF\xBD"
                         "\xEF\xBF\xBD\xEF\xBF\xBD"
                         "\xEF\xBF\xBD\xEF\xBF\xBD"
                         "\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD"
                         "\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD"
                         "\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD"
                         "\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD\xEF\xBF\xBD"
                         "Z") == 0);
            free(s);
        }
    }

    /* Empty, NULL, and sticky error handling */
    opslet_jbuf_init(&jb);
    CHECK_INT_EQ(opslet_jbuf_append_json_sanitized_bytes(&jb, NULL, 0u), OPSLET_OK);
    s = opslet_jbuf_detach(&jb, &slen);
    CHECK(s != NULL && strcmp(s, "\"\"") == 0 && slen == 2u);
    free(s);

    CHECK_INT_EQ(opslet_jbuf_append_json_sanitized_bytes(NULL, "x", 1u), OPSLET_E_INVAL);

    opslet_jbuf_init(&jb);
    CHECK_INT_EQ(opslet_jbuf_append_json_sanitized_bytes(&jb, NULL, 1u), OPSLET_E_INVAL);
    CHECK_INT_EQ(opslet_jbuf_append_json_sanitized_bytes(&jb, "ok", 2u), OPSLET_E_INVAL);
    s = opslet_jbuf_detach(&jb, &slen);
    CHECK(s == NULL && slen == 0u);
}

typedef struct {
    int count;
    char keys[4][16];
    char vals[4][16];
    int stop_at;
} map_iter_ctx_t;

static int map_iter_cb(const char *k, const char *v, void *ud) {
    map_iter_ctx_t *ctx = (map_iter_ctx_t *) ud;
    if (ctx->count < 4) {
        snprintf(ctx->keys[ctx->count], sizeof(ctx->keys[ctx->count]), "%s", k);
        snprintf(ctx->vals[ctx->count], sizeof(ctx->vals[ctx->count]), "%s", v);
    }
    ctx->count++;
    if (ctx->stop_at > 0 && ctx->count >= ctx->stop_at) {
        return 42;
    }
    return 0;
}

typedef struct {
    int count;
    size_t last_idx;
    char elems[4][16];
    int stop_at;
} arr_iter_ctx_t;

static int arr_iter_cb(const char *elem, size_t len, size_t idx, void *ud) {
    arr_iter_ctx_t *ctx = (arr_iter_ctx_t *) ud;
    if (ctx->count < 4) {
        size_t copy = len < 15u ? len : 15u;
        memcpy(ctx->elems[ctx->count], elem, copy);
        ctx->elems[ctx->count][copy] = '\0';
    }
    ctx->count++;
    ctx->last_idx = idx;
    if (ctx->stop_at > 0 && ctx->count >= ctx->stop_at) {
        return 77;
    }
    return 0;
}

static void test_json_scanner_and_getters(void) {
    char buf[64];
    char *alloc_s = NULL;
    size_t alloc_len = 0u;
    int64_t i64 = 0;
    uint64_t u64 = 0u;
    int iv = 0;
    uint32_t u32 = 0u;
    bool bv = false;
    const char *obj = NULL;
    size_t obj_len = 0u;

    /* Valid escapes, BMP UTF-8, and UTF-16 surrogate pair (U+1F600) */
    {
        const char *js =
            "{\"esc\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\","
            "\"u\":\"\\u0041\\u00e9\\u4e2d\\uD83D\\uDE00\","
            "\"dup\":\"first\",\"dup\":\"second\","
            "\"k\\u0065y\":\"escaped-key\",\"nil\":null}";
        size_t jlen = strlen(js);

        CHECK_INT_EQ(opslet_json_get_str(js, jlen, "esc", buf, sizeof(buf)), OPSLET_OK);
        CHECK(strcmp(buf, "\"\\/\b\f\n\r\t") == 0);

        CHECK_INT_EQ(opslet_json_get_str_alloc(js, jlen, "u", &alloc_s, &alloc_len), OPSLET_OK);
        CHECK(alloc_s != NULL && alloc_len == 10u);
        if (alloc_s != NULL) {
            const uint8_t exp_utf8[10] = {
                0x41, 0xC3, 0xA9, 0xE4, 0xB8, 0xAD, 0xF0, 0x9F, 0x98, 0x80
            };
            CHECK(memcmp(alloc_s, exp_utf8, sizeof(exp_utf8)) == 0);
            free(alloc_s);
        }

        /* Duplicate keys: RFC 8259 last-wins */
        CHECK_INT_EQ(opslet_json_get_str(js, jlen, "dup", buf, sizeof(buf)), OPSLET_OK);
        CHECK(strcmp(buf, "second") == 0);

        /* Escaped key lookup */
        CHECK_INT_EQ(opslet_json_get_str(js, jlen, "key", buf, sizeof(buf)), OPSLET_OK);
        CHECK(strcmp(buf, "escaped-key") == 0);

        /* Overflow and null -> NOT_FOUND */
        CHECK_INT_EQ(opslet_json_get_str(js, jlen, "dup", buf, 6u), OPSLET_E_OVERFLOW);
        CHECK_INT_EQ(opslet_json_get_str(js, jlen, "nil", buf, sizeof(buf)), OPSLET_E_NOT_FOUND);
        CHECK_INT_EQ(opslet_json_get_str(js, jlen, "absent", buf, sizeof(buf)), OPSLET_E_NOT_FOUND);
    }

    /* Invalid escapes, unpaired surrogates, NUL, trailing garbage, nesting depth */
    {
        const char *bad_cases[] = {
            "{\"a\":\"\\u0000\"}",         /* embedded NUL via unicode escape */
            "{\"a\":\"\\uD83D\"}",         /* lone high surrogate */
            "{\"a\":\"\\uD83D\\u0041\"}",  /* high surrogate + non-low */
            "{\"a\":\"\\uDE00\"}",         /* lone low surrogate */
            "{\"a\":\"\\u12\"}",           /* truncated unicode escape */
            "{\"a\":\"\\x41\"}",           /* invalid escape char */
            "{\"a\":\"line\nbreak\"}",     /* raw control char in string */
            "{\"a\":01}",                  /* leading zero in number */
            "{\"a\":1} trailing",          /* trailing garbage */
            "{\"a\":1,}",                  /* trailing comma */
        };
        size_t i;
        for (i = 0u; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
            CHECK_INT_EQ(opslet_json_get_str(bad_cases[i], strlen(bad_cases[i]),
                                             "a", buf, sizeof(buf)), OPSLET_E_JSON);
        }

        /* Raw NUL byte embedded in JSON buffer */
        {
            const char raw_nul[] = "{\"a\":\"ok\0\"}";
            CHECK_INT_EQ(opslet_json_get_str(raw_nul, sizeof(raw_nul) - 1u,
                                             "a", buf, sizeof(buf)), OPSLET_E_JSON);
        }

        /* Excessive nesting depth (> 30) rejected */
        {
            char deep[128];
            size_t d = 32u;
            memset(deep, '[', d);
            memset(deep + d, ']', d);
            deep[2u * d] = '\0';
            {
                arr_iter_ctx_t actx;
                memset(&actx, 0, sizeof(actx));
                CHECK_INT_EQ(opslet_json_iter_array(deep, 2u * d, NULL, arr_iter_cb, &actx),
                             OPSLET_E_JSON);
            }
        }
    }

    /* Integer boundaries */
    {
        const char *nums =
            "{\"imin\":-9223372036854775808,\"imax\":9223372036854775807,"
            "\"iovf\":9223372036854775808,\"iudf\":-9223372036854775809,"
            "\"umax\":18446744073709551615,\"uovf\":18446744073709551616,"
            "\"neg\":-1,\"neg0\":-0,\"exact0\":42.000,\"frac\":1.5,\"exp\":1e2,"
            "\"u32max\":4294967295,\"u32ovf\":4294967296,"
            "\"b_t\":true,\"b_f\":false,\"b_bad\":\"true\",\"sub\":{\"x\":1}}";
        size_t nlen = strlen(nums);

        CHECK_INT_EQ(opslet_json_get_i64(nums, nlen, "imin", &i64), OPSLET_OK);
        CHECK(i64 == INT64_MIN);
        CHECK_INT_EQ(opslet_json_get_i64(nums, nlen, "imax", &i64), OPSLET_OK);
        CHECK(i64 == INT64_MAX);
        CHECK_INT_EQ(opslet_json_get_i64(nums, nlen, "exact0", &i64), OPSLET_OK);
        CHECK_INT_EQ(i64, 42);
        CHECK_INT_EQ(opslet_json_get_i64(nums, nlen, "iovf", &i64), OPSLET_E_OVERFLOW);
        CHECK_INT_EQ(opslet_json_get_i64(nums, nlen, "iudf", &i64), OPSLET_E_OVERFLOW);
        CHECK_INT_EQ(opslet_json_get_i64(nums, nlen, "frac", &i64), OPSLET_E_INVAL);
        CHECK_INT_EQ(opslet_json_get_i64(nums, nlen, "exp", &i64), OPSLET_E_INVAL);

        CHECK_INT_EQ(opslet_json_get_u64(nums, nlen, "umax", &u64), OPSLET_OK);
        CHECK_U64_EQ(u64, UINT64_MAX);
        CHECK_INT_EQ(opslet_json_get_u64(nums, nlen, "neg0", &u64), OPSLET_OK);
        CHECK_U64_EQ(u64, 0ULL);
        CHECK_INT_EQ(opslet_json_get_u64(nums, nlen, "neg", &u64), OPSLET_E_OVERFLOW);
        CHECK_INT_EQ(opslet_json_get_u64(nums, nlen, "uovf", &u64), OPSLET_E_OVERFLOW);

        CHECK_INT_EQ(opslet_json_get_u32(nums, nlen, "u32max", &u32), OPSLET_OK);
        CHECK_U64_EQ(u32, UINT32_MAX);
        CHECK_INT_EQ(opslet_json_get_u32(nums, nlen, "u32ovf", &u32), OPSLET_E_OVERFLOW);
        CHECK_INT_EQ(opslet_json_get_int(nums, nlen, "imax", &iv), OPSLET_E_OVERFLOW);
        CHECK_INT_EQ(opslet_json_get_int(nums, nlen, "neg", &iv), OPSLET_OK);
        CHECK_INT_EQ(iv, -1);

        CHECK_INT_EQ(opslet_json_get_bool(nums, nlen, "b_t", &bv), OPSLET_OK);
        CHECK(bv == true);
        CHECK_INT_EQ(opslet_json_get_bool(nums, nlen, "b_f", &bv), OPSLET_OK);
        CHECK(bv == false);
        CHECK_INT_EQ(opslet_json_get_bool(nums, nlen, "b_bad", &bv), OPSLET_E_INVAL);

        CHECK_INT_EQ(opslet_json_get_obj(nums, nlen, "sub", &obj, &obj_len), OPSLET_OK);
        CHECK(obj_len == 7u && memcmp(obj, "{\"x\":1}", 7u) == 0);
        CHECK_INT_EQ(opslet_json_get_obj(nums, nlen, "b_t", &obj, &obj_len), OPSLET_E_INVAL);
    }

    /* Map and array iterators */
    {
        const char *mjson = "{\"env\":{\"A\":\"1\",\"B\":\"2\"},\"bad\":{\"A\":1}}";
        map_iter_ctx_t mctx;

        memset(&mctx, 0, sizeof(mctx));
        CHECK_INT_EQ(opslet_json_iter_str_map(mjson, strlen(mjson), "env", map_iter_cb, &mctx),
                     OPSLET_OK);
        CHECK_INT_EQ(mctx.count, 2);
        CHECK(strcmp(mctx.keys[0], "A") == 0 && strcmp(mctx.vals[0], "1") == 0);
        CHECK(strcmp(mctx.keys[1], "B") == 0 && strcmp(mctx.vals[1], "2") == 0);

        memset(&mctx, 0, sizeof(mctx));
        mctx.stop_at = 1;
        CHECK_INT_EQ(opslet_json_iter_str_map(mjson, strlen(mjson), "env", map_iter_cb, &mctx), 42);
        CHECK_INT_EQ(mctx.count, 1);

        memset(&mctx, 0, sizeof(mctx));
        CHECK_INT_EQ(opslet_json_iter_str_map(mjson, strlen(mjson), "bad", map_iter_cb, &mctx),
                     OPSLET_E_INVAL);
    }
    {
        const char *ajson = "{\"items\":[1,\"two\",{\"k\":3}]}";
        arr_iter_ctx_t actx;

        memset(&actx, 0, sizeof(actx));
        CHECK_INT_EQ(opslet_json_iter_array(ajson, strlen(ajson), "items", arr_iter_cb, &actx),
                     OPSLET_OK);
        CHECK_INT_EQ(actx.count, 3);
        CHECK(strcmp(actx.elems[0], "1") == 0);
        CHECK(strcmp(actx.elems[1], "\"two\"") == 0);
        CHECK(strcmp(actx.elems[2], "{\"k\":3}") == 0);

        memset(&actx, 0, sizeof(actx));
        actx.stop_at = 2;
        CHECK_INT_EQ(opslet_json_iter_array("[10,20,30]", 10u, NULL, arr_iter_cb, &actx), 77);
        CHECK_INT_EQ(actx.count, 2);
    }
}

static void test_envelope_codec(void) {
    char *js = NULL;
    size_t jlen = 0u;
    opslet_envelope_t env;

    /* Build + parse req with ts and data */
    js = opslet_envelope_build_req("req-1", "sys.ping", 1700000000123LL, "{\"k\":1}", &jlen);
    CHECK(js != NULL && jlen > 0u);
    if (js != NULL) {
        CHECK_INT_EQ(opslet_envelope_parse(js, jlen, &env), OPSLET_OK);
        CHECK_INT_EQ(env.v, 1);
        CHECK(strcmp(env.id, "req-1") == 0);
        CHECK(strcmp(env.type, "req") == 0);
        CHECK(strcmp(env.op, "sys.ping") == 0);
        CHECK(env.has_ts && env.ts == 1700000000123LL);
        CHECK(!env.has_err);
        CHECK(env.raw_data_json != NULL && strcmp(env.raw_data_json, "{\"k\":1}") == 0);
        opslet_envelope_free(&env);
        free(js);
    }

    /* Build + parse resp_ok without ts and NULL data -> "{}" */
    js = opslet_envelope_build_resp_ok("req-1", "sys.ping", 0, NULL, &jlen);
    CHECK(js != NULL);
    if (js != NULL) {
        CHECK_INT_EQ(opslet_envelope_parse(js, jlen, &env), OPSLET_OK);
        CHECK(!env.has_ts && !env.has_err);
        CHECK(strcmp(env.type, "resp") == 0);
        CHECK(env.raw_data_json != NULL && strcmp(env.raw_data_json, "{}") == 0);
        opslet_envelope_free(&env);
        free(js);
    }

    /* Build + parse resp_err with default msg (NULL -> canonical name) */
    js = opslet_envelope_build_resp_err("req-2", "file.get", 0,
                                        OPSLET_ERR_NOT_FOUND, NULL, &jlen);
    CHECK(js != NULL);
    if (js != NULL) {
        CHECK_INT_EQ(opslet_envelope_parse(js, jlen, &env), OPSLET_OK);
        CHECK(env.has_err);
        CHECK_INT_EQ(env.err_code, OPSLET_ERR_NOT_FOUND);
        CHECK(strcmp(env.err_msg, "NOT_FOUND") == 0);
        CHECK(env.raw_data_json == NULL);
        opslet_envelope_free(&env);
        free(js);
    }

    /* Build + parse event */
    js = opslet_envelope_build_event("ev-1", "exec.exit", 100LL, "{\"code\":0}", &jlen);
    CHECK(js != NULL);
    if (js != NULL) {
        CHECK_INT_EQ(opslet_envelope_parse(js, jlen, &env), OPSLET_OK);
        CHECK(strcmp(env.type, "event") == 0);
        opslet_envelope_free(&env);
        free(js);
    }

    /* Long UTF-8 err.msg (> 127 bytes) truncates cleanly on UTF-8 boundary */
    {
        char long_msg[160];
        size_t p = 0u;
        memset(long_msg, 'a', 126u);
        p = 126u;
        /* 3-byte UTF-8 char at bytes 126..128 must not be split at byte 127 */
        long_msg[p++] = '\xE4';
        long_msg[p++] = '\xB8';
        long_msg[p++] = '\xAD';
        long_msg[p] = '\0';

        js = opslet_envelope_build_resp_err("req-3", "sys.ping", 0,
                                            OPSLET_ERR_BAD_REQUEST, long_msg, &jlen);
        CHECK(js != NULL);
        if (js != NULL) {
            CHECK_INT_EQ(opslet_envelope_parse(js, jlen, &env), OPSLET_OK);
            CHECK_U64_EQ(strlen(env.err_msg), 126u);
            opslet_envelope_free(&env);
            free(js);
        }
    }

    /* Invalid builder args */
    CHECK(opslet_envelope_build_req("", "sys.ping", 0, NULL, NULL) == NULL);
    CHECK(opslet_envelope_build_req("r1", "nodot", 0, NULL, NULL) == NULL);
    CHECK(opslet_envelope_build_req("r1", "sys.ping", 0, "[1,2]", NULL) == NULL);
    CHECK(opslet_envelope_build_resp_err("r1", "sys.ping", 0, 0, "bad", NULL) == NULL);

    /* Invalid envelopes on parse */
    {
        const char *bad_ver = "{\"v\":2,\"id\":\"r1\",\"type\":\"req\",\"op\":\"sys.ping\"}";
        const char *err_on_req =
            "{\"v\":1,\"id\":\"r1\",\"type\":\"req\",\"op\":\"sys.ping\",\"err\":{\"code\":4000,\"msg\":\"x\"}}";
        const char *both_err_data =
            "{\"v\":1,\"id\":\"r1\",\"type\":\"resp\",\"op\":\"sys.ping\","
            "\"err\":{\"code\":4000,\"msg\":\"x\"},\"data\":{}}";
        const char *bad_type = "{\"v\":1,\"id\":\"r1\",\"type\":\"ping\",\"op\":\"sys.ping\"}";
        const char *bad_code =
            "{\"v\":1,\"id\":\"r1\",\"type\":\"resp\",\"op\":\"sys.ping\",\"err\":{\"code\":0,\"msg\":\"x\"}}";

        CHECK_INT_EQ(opslet_envelope_parse(bad_ver, strlen(bad_ver), &env), OPSLET_E_VERSION);
        CHECK_INT_EQ(opslet_envelope_parse(err_on_req, strlen(err_on_req), &env), OPSLET_E_INVAL);
        CHECK_INT_EQ(opslet_envelope_parse(both_err_data, strlen(both_err_data), &env), OPSLET_E_INVAL);
        CHECK_INT_EQ(opslet_envelope_parse(bad_type, strlen(bad_type), &env), OPSLET_E_INVAL);
        CHECK_INT_EQ(opslet_envelope_parse(bad_code, strlen(bad_code), &env), OPSLET_E_INVAL);
    }
}

static void test_token_equal(void) {
    CHECK(opslet_token_equal("secret-123", 10u, "secret-123", 10u));
    CHECK(!opslet_token_equal("secret-124", 10u, "secret-123", 10u));
    CHECK(!opslet_token_equal("secret-12", 9u, "secret-123", 10u));
    CHECK(!opslet_token_equal("secret-1234", 11u, "secret-123", 10u));
    CHECK(!opslet_token_equal("", 0u, "", 0u));
    CHECK(!opslet_token_equal(NULL, 3u, "abc", 3u));
    CHECK(!opslet_token_equal("abc", 3u, NULL, 3u));
    CHECK(opslet_token_equal_cstr("tok-xyz", "tok-xyz"));
    CHECK(!opslet_token_equal_cstr("tok-xyz", "tok-xyZ"));
    CHECK(!opslet_token_equal_cstr(NULL, "tok-xyz"));
}

int main(void) {
    test_err_names_and_validators();
    test_binary_frame_codec();
    test_json_escaping_and_jbuf();
    test_json_sanitized_bytes();
    test_json_scanner_and_getters();
    test_envelope_codec();
    test_token_equal();

    OPSLET_TEST_SUMMARY();
}
