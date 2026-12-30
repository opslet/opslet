/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/http_chunk.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_failures++; \
    } \
} while (0)

#define CHECK_INT_EQ(a, b) do { \
    long long _a = (long long) (a); \
    long long _b = (long long) (b); \
    g_checks++; \
    if (_a != _b) { \
        fprintf(stderr, "FAIL %s:%d: %s (%lld) != %s (%lld)\n", \
                __FILE__, __LINE__, #a, _a, #b, _b); \
        g_failures++; \
    } \
} while (0)

typedef struct {
    char   buf[256];
    size_t len;
    int    fail_after;
    int    calls;
} sink_t;

static int sink_cb(void *ctx, const uint8_t *data, size_t len) {
    sink_t *s = (sink_t *) ctx;
    s->calls++;
    if (s->fail_after > 0 && s->calls >= s->fail_after) {
        return -1;
    }
    if (s->len + len < sizeof(s->buf)) {
        memcpy(s->buf + s->len, data, len);
        s->len += len;
        s->buf[s->len] = '\0';
    }
    return 0;
}

/* Feed wire bytes in steps of step_size using a small sliding window buffer. */
static opslet_http_chunk_rc_t feed_split(const char *wire, size_t wire_len,
                                         size_t step_size, bool parse_trailers,
                                         sink_t *sink, size_t *total_consumed,
                                         const char **out_err) {
    opslet_http_chunk_decoder_t dec;
    uint8_t pending[512];
    size_t pending_len = 0u;
    size_t pos = 0u;
    size_t consumed_all = 0u;
    opslet_http_chunk_rc_t rc = OPSLET_CHUNK_OK;

    opslet_http_chunk_init(&dec, parse_trailers);
    memset(sink, 0, sizeof(*sink));

    while (pos < wire_len) {
        size_t take = wire_len - pos;
        size_t consumed = 0u;
        if (take > step_size) {
            take = step_size;
        }
        memcpy(pending + pending_len, wire + pos, take);
        pending_len += take;
        pos += take;

        rc = opslet_http_chunk_feed(&dec, pending, pending_len, &consumed,
                                    sink_cb, sink, out_err);
        consumed_all += consumed;
        if (consumed > 0u && consumed < pending_len) {
            memmove(pending, pending + consumed, pending_len - consumed);
        }
        pending_len -= consumed;
        if (rc != OPSLET_CHUNK_OK) {
            break;
        }
    }
    if (total_consumed != NULL) {
        *total_consumed = consumed_all;
    }
    return rc;
}

static void test_valid_chunks_and_splits(void) {
    const char *wire =
        "5\r\nHello\r\n"
        "a ;ext=1;foo=\"bar\"\r\n, World!12\r\n"
        "0003\t;ok\r\n345\r\n"
        "0 ;last\r\n\r\n"
        "TRAILING_NEXT_REQ";
    size_t expected_consumed = strlen(wire) - strlen("TRAILING_NEXT_REQ");
    const size_t steps[] = {1u, 2u, 3u, 5u, 7u, 16u, 256u};
    size_t i;
    sink_t sink;
    const char *err = NULL;

    for (i = 0u; i < sizeof(steps) / sizeof(steps[0]); i++) {
        size_t consumed = 0u;
        opslet_http_chunk_rc_t rc = feed_split(wire, strlen(wire), steps[i],
                                               false, &sink, &consumed, &err);
        CHECK_INT_EQ(rc, OPSLET_CHUNK_DONE_RC);
        CHECK(err == NULL);
        CHECK_INT_EQ(consumed, expected_consumed);
        CHECK(strcmp(sink.buf, "Hello, World!12345") == 0);
    }

    /* Empty chunked body (uppercase/lowercase hex and zero chunk) */
    {
        size_t consumed = 0u;
        const char *empty_wire = "0\r\n\r\n";
        CHECK_INT_EQ(feed_split(empty_wire, strlen(empty_wire), 1u, false,
                                &sink, &consumed, &err), OPSLET_CHUNK_DONE_RC);
        CHECK_INT_EQ(consumed, 5);
        CHECK_INT_EQ(sink.len, 0);
    }

    /* Uppercase hex chunk size */
    {
        size_t consumed = 0u;
        const char *hex_wire = "A\r\n0123456789\r\n0\r\n\r\n";
        CHECK_INT_EQ(feed_split(hex_wire, strlen(hex_wire), 2u, false,
                                &sink, &consumed, &err), OPSLET_CHUNK_DONE_RC);
        CHECK_INT_EQ(consumed, strlen(hex_wire));
        CHECK(strcmp(sink.buf, "0123456789") == 0);
    }
}

static void test_trailers(void) {
    const char *wire =
        "4\r\nBody\r\n"
        "0\r\n"
        "X-Checksum: deadbeef\r\n"
        "X-End: yes\r\n"
        "\r\n";
    sink_t sink;
    size_t consumed = 0u;
    const char *err = NULL;

    /* parse_trailers = true accepts multiple trailer lines across 1-byte splits */
    CHECK_INT_EQ(feed_split(wire, strlen(wire), 1u, true, &sink, &consumed, &err),
                 OPSLET_CHUNK_DONE_RC);
    CHECK_INT_EQ(consumed, strlen(wire));
    CHECK(strcmp(sink.buf, "Body") == 0);
    CHECK(err == NULL);

    /* parse_trailers = false rejects non-empty trailer */
    CHECK_INT_EQ(feed_split(wire, strlen(wire), 64u, false, &sink, &consumed, &err),
                 OPSLET_CHUNK_ERR_PROTO);
    CHECK(err != NULL);
}

static void test_smuggling_and_malformed(void) {
    const char *bad_streams[] = {
        "4\nTest\r\n0\r\n\r\n",             /* bare LF in chunk size */
        "4\rTest\r\n0\r\n\r\n",             /* bare CR in chunk size */
        "4\r\nTest\n0\r\n\r\n",             /* bare LF in data terminator */
        "4\r\nTest\r0\r\n\r\n",             /* bare CR in data terminator */
        "4\r\nTestXY0\r\n\r\n",             /* non-CRLF data terminator */
        "0\r\n\n",                          /* bare LF ending trailer */
        "0\r\nX-A: 1\n\r\n",                /* bare LF inside trailer */
        "0\r\nX-A: 1\rX-B: 2\r\n\r\n",      /* bare CR inside trailer */
        "\r\n",                             /* empty chunk size */
        " 4\r\nTest\r\n0\r\n\r\n",          /* leading space before hex size */
        "+4\r\nTest\r\n0\r\n\r\n",          /* plus sign */
        "-1\r\n0\r\n\r\n",                  /* negative sign */
        "4g\r\nTest\r\n0\r\n\r\n",          /* invalid hex digit */
        "4 ext\r\nTest\r\n0\r\n\r\n",       /* malformed extension without ';' */
        "10000000000000000\r\n",            /* uint64 chunk size overflow */
    };
    size_t i;
    opslet_http_chunk_decoder_t dec;
    size_t consumed = 0u;
    const char *err = NULL;

    for (i = 0u; i < sizeof(bad_streams) / sizeof(bad_streams[0]); i++) {
        sink_t sink;
        opslet_http_chunk_rc_t rc = feed_split(bad_streams[i], strlen(bad_streams[i]),
                                               64u, true, &sink, &consumed, &err);
        CHECK_INT_EQ(rc, OPSLET_CHUNK_ERR_PROTO);
        CHECK(err != NULL);
    }

    /* Invalid decoder / buffer arguments */
    CHECK_INT_EQ(opslet_http_chunk_feed(NULL, (const uint8_t *) "0\r\n\r\n", 5u,
                                        &consumed, NULL, NULL, &err),
                 OPSLET_CHUNK_ERR_PROTO);
    opslet_http_chunk_init(&dec, false);
    CHECK_INT_EQ(opslet_http_chunk_feed(&dec, NULL, 1u, &consumed, NULL, NULL, &err),
                 OPSLET_CHUNK_ERR_PROTO);
}

static void test_limits_overflow_and_callback_abort(void) {
    opslet_http_chunk_decoder_t dec;
    size_t consumed = 0u;
    const char *err = NULL;

    /* Max 64-bit hex chunk size (UINT64_MAX) accepted cleanly */
    opslet_http_chunk_init(&dec, false);
    CHECK_INT_EQ(opslet_http_chunk_feed(&dec, (const uint8_t *) "ffffffffffffffff\r\n",
                                        18u, &consumed, NULL, NULL, &err),
                 OPSLET_CHUNK_OK);
    CHECK_INT_EQ(consumed, 18);
    CHECK(dec.state == OPSLET_CHUNK_DATA);
    CHECK(dec.chunk_rem == UINT64_MAX);

    /* Chunk header line limit: exact OPSLET_HTTP_CHUNK_HDR_MAX (1024B) succeeds, +1 fails */
    {
        uint8_t *hdr = (uint8_t *) malloc(OPSLET_HTTP_CHUNK_HDR_MAX + 16u);
        CHECK(hdr != NULL);
        if (hdr != NULL) {
            hdr[0] = (uint8_t) '0';
            hdr[1] = (uint8_t) ';';
            memset(hdr + 2u, 'a', OPSLET_HTTP_CHUNK_HDR_MAX - 2u);
            memcpy(hdr + OPSLET_HTTP_CHUNK_HDR_MAX, "\r\n\r\n", 4u);

            opslet_http_chunk_init(&dec, false);
            CHECK_INT_EQ(opslet_http_chunk_feed(&dec, hdr, OPSLET_HTTP_CHUNK_HDR_MAX + 4u,
                                                &consumed, NULL, NULL, &err),
                         OPSLET_CHUNK_DONE_RC);
            CHECK_INT_EQ(consumed, OPSLET_HTTP_CHUNK_HDR_MAX + 4u);

            /* 1025-byte header line (with CRLF) rejected */
            hdr[OPSLET_HTTP_CHUNK_HDR_MAX] = (uint8_t) 'a';
            memcpy(hdr + OPSLET_HTTP_CHUNK_HDR_MAX + 1u, "\r\n\r\n", 4u);
            opslet_http_chunk_init(&dec, false);
            CHECK_INT_EQ(opslet_http_chunk_feed(&dec, hdr, OPSLET_HTTP_CHUNK_HDR_MAX + 5u,
                                                &consumed, NULL, NULL, &err),
                         OPSLET_CHUNK_ERR_PROTO);

            /* 1025-byte header without CRLF rejected early */
            opslet_http_chunk_init(&dec, false);
            CHECK_INT_EQ(opslet_http_chunk_feed(&dec, hdr, OPSLET_HTTP_CHUNK_HDR_MAX + 1u,
                                                &consumed, NULL, NULL, &err),
                         OPSLET_CHUNK_ERR_PROTO);

            free(hdr);
        }
    }

    /* Trailer total limit: exact OPSLET_HTTP_CHUNK_TRAILER_MAX (4096B) succeeds, +1 fails */
    {
        size_t alloc_sz = 3u + OPSLET_HTTP_CHUNK_TRAILER_MAX + 16u;
        uint8_t *buf = (uint8_t *) malloc(alloc_sz);
        CHECK(buf != NULL);
        if (buf != NULL) {
            /* "0\r\n" + (4092 bytes of 'X' + "\r\n") + "\r\n" => trailer_bytes == 4096 */
            memcpy(buf, "0\r\n", 3u);
            memset(buf + 3u, 'X', OPSLET_HTTP_CHUNK_TRAILER_MAX - 4u);
            memcpy(buf + 3u + OPSLET_HTTP_CHUNK_TRAILER_MAX - 4u, "\r\n\r\n", 4u);

            opslet_http_chunk_init(&dec, true);
            CHECK_INT_EQ(opslet_http_chunk_feed(&dec, buf, 3u + OPSLET_HTTP_CHUNK_TRAILER_MAX,
                                                &consumed, NULL, NULL, &err),
                         OPSLET_CHUNK_DONE_RC);
            CHECK_INT_EQ(consumed, 3u + OPSLET_HTTP_CHUNK_TRAILER_MAX);

            /* 1 byte over trailer limit fails */
            memset(buf + 3u, 'X', OPSLET_HTTP_CHUNK_TRAILER_MAX - 3u);
            memcpy(buf + 3u + OPSLET_HTTP_CHUNK_TRAILER_MAX - 3u, "\r\n\r\n", 4u);
            opslet_http_chunk_init(&dec, true);
            CHECK_INT_EQ(opslet_http_chunk_feed(&dec, buf, 3u + OPSLET_HTTP_CHUNK_TRAILER_MAX + 1u,
                                                &consumed, NULL, NULL, &err),
                         OPSLET_CHUNK_ERR_PROTO);

            /* Incomplete trailer (no CRLF) exceeding limit fails early */
            memset(buf + 3u, 'X', OPSLET_HTTP_CHUNK_TRAILER_MAX + 1u);
            opslet_http_chunk_init(&dec, true);
            CHECK_INT_EQ(opslet_http_chunk_feed(&dec, buf, 3u + OPSLET_HTTP_CHUNK_TRAILER_MAX + 1u,
                                                &consumed, NULL, NULL, &err),
                         OPSLET_CHUNK_ERR_PROTO);

            free(buf);
        }
    }

    /* Data callback abort returns OPSLET_CHUNK_ERR_CB without consuming rejected chunk data */
    {
        const char *wire = "5\r\nHello\r\n5\r\nWorld\r\n0\r\n\r\n";
        sink_t sink;
        memset(&sink, 0, sizeof(sink));
        sink.fail_after = 2; /* accept first chunk, reject second chunk */

        opslet_http_chunk_init(&dec, false);
        CHECK_INT_EQ(opslet_http_chunk_feed(&dec, (const uint8_t *) wire, strlen(wire),
                                            &consumed, sink_cb, &sink, &err),
                     OPSLET_CHUNK_ERR_CB);
        CHECK(err != NULL);
        CHECK(strcmp(sink.buf, "Hello") == 0);
        /* Consumed "5\r\nHello\r\n5\r\n" (13 bytes), stopped before "World" */
        CHECK_INT_EQ(consumed, 13);
    }
}

int main(void) {
    test_valid_chunks_and_splits();
    test_trailers();
    test_smuggling_and_malformed();
    test_limits_overflow_and_callback_abort();

    if (g_failures != 0) {
        fprintf(stderr, "FAILED: %d/%d checks failed\n", g_failures, g_checks);
        return 1;
    }
    printf("PASS: %d checks\n", g_checks);
    return 0;
}
