/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/pal.h"
#include "opslet/utf8_win.h"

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

#define CHECK_STR_EQ(a, b) do { \
    const char *_a = (a); \
    const char *_b = (b); \
    g_checks++; \
    if (_a == NULL || _b == NULL || strcmp(_a, _b) != 0) { \
        fprintf(stderr, "FAIL %s:%d: %s ('%s') != %s ('%s')\n", \
                __FILE__, __LINE__, #a, _a ? _a : "(null)", #b, _b ? _b : "(null)"); \
        g_failures++; \
    } \
} while (0)

/* Helper: append UTF-8 string to uint16_t buffer for building test UTF-16 command lines. */
static size_t utf8_to_u16_helper(const char *u8, uint16_t *out, size_t cap) {
    opslet_utf8_to_u16_stream_t st;
    size_t consumed = 0u;
    size_t n;
    opslet_utf8_to_u16_init(&st);
    n = opslet_utf8_to_u16_feed(&st, (const uint8_t *) u8, strlen(u8), &consumed, out, cap - 1u);
    out[n] = 0u;
    return n;
}

static void test_cmdline_u16(void) {
    uint16_t wcmd[512];
    int argc = 0;
    char **argv = NULL;

    /* 1. Quoted argv[0] (literal backslashes), Chinese/Spanish/Emoji, escapes, empty arg */
    utf8_to_u16_helper(
        "\"prog dir\\opsctl.exe\"  --cwd \"dir\\\\\"  \"\"  \"a\\\"b\"  \"a\"\"b\"  "
        "\"\"\"\"  \"你好\"  \"¡Hola señor!\"  \"🚀\"\tplain",
        wcmd, sizeof(wcmd) / sizeof(wcmd[0]));
    CHECK_INT_EQ(opslet_win_parse_cmdline_u16(wcmd, &argc, &argv), 0);
    CHECK_INT_EQ(argc, 11);
    CHECK(argv != NULL && argv[11] == NULL);
    CHECK_STR_EQ(argv[0], "prog dir\\opsctl.exe");
    CHECK_STR_EQ(argv[1], "--cwd");
    CHECK_STR_EQ(argv[2], "dir\\");
    CHECK_STR_EQ(argv[3], "");
    CHECK_STR_EQ(argv[4], "a\"b");
    CHECK_STR_EQ(argv[5], "a\"b");
    CHECK_STR_EQ(argv[6], "\"");
    CHECK_STR_EQ(argv[7], "\xE4\xBD\xA0\xE5\xA5\xBD"); /* 你好 */
    CHECK_STR_EQ(argv[8], "\xC2\xA1Hola se\xC3\xB1or!"); /* ¡Hola señor! */
    CHECK_STR_EQ(argv[9], "\xF0\x9F\x9A\x80"); /* 🚀 */
    CHECK_STR_EQ(argv[10], "plain");
    opslet_win_free_utf8_argv(argc, argv);

    /* 2. Odd trailing backslashes before quote: "dir\\\"" -> dir\" */
    utf8_to_u16_helper("opslet.exe \"dir\\\\\\\"\" end", wcmd, sizeof(wcmd) / sizeof(wcmd[0]));
    CHECK_INT_EQ(opslet_win_parse_cmdline_u16(wcmd, &argc, &argv), 0);
    CHECK_INT_EQ(argc, 3);
    CHECK_STR_EQ(argv[0], "opslet.exe");
    CHECK_STR_EQ(argv[1], "dir\\\"");
    CHECK_STR_EQ(argv[2], "end");
    opslet_win_free_utf8_argv(argc, argv);

    /* 3. Lone UTF-16 surrogate converts cleanly to U+FFFD */
    {
        static const uint16_t lone[] = { 'p', ' ', 0xD800u, 'x', 0u };
        CHECK_INT_EQ(opslet_win_parse_cmdline_u16(lone, &argc, &argv), 0);
        CHECK_INT_EQ(argc, 2);
        CHECK_STR_EQ(argv[0], "p");
        CHECK_STR_EQ(argv[1], "\xEF\xBF\xBDx");
        opslet_win_free_utf8_argv(argc, argv);
    }

    /* 4. Empty and NULL command lines */
    {
        static const uint16_t empty[] = { ' ', '\t', 0u };
        CHECK_INT_EQ(opslet_win_parse_cmdline_u16(empty, &argc, &argv), 0);
        CHECK_INT_EQ(argc, 0);
        CHECK(argv != NULL && argv[0] == NULL);
        opslet_win_free_utf8_argv(argc, argv);

        CHECK_INT_EQ(opslet_win_parse_cmdline_u16(NULL, &argc, &argv), 0);
        CHECK_INT_EQ(argc, 0);
        CHECK(argv != NULL && argv[0] == NULL);
        opslet_win_free_utf8_argv(argc, argv);
    }
}

/* Mock CP936 (GBK) subset decoder covering test characters:
 * 静(BE B2), 默(C4 AC), 安(B0 B2), 装(D7 B0), 中(D6 D0), 文(CE C4). */
static bool mock_gbk_is_lead(uint8_t b, void *ctx) {
    (void) ctx;
    return b >= 0x81u && b <= 0xFEu;
}

static size_t mock_gbk_decode(const uint8_t *src, size_t src_len,
                              uint8_t *dst, size_t dst_cap, void *ctx) {
    size_t i = 0u;
    size_t out = 0u;
    (void) ctx;
    while (i < src_len) {
        if (src[i] < 0x80u) {
            if (out + 1u > dst_cap) break;
            dst[out++] = src[i++];
            continue;
        }
        if (i + 1u < src_len) {
            uint16_t pair = (uint16_t) (((uint16_t) src[i] << 8) | src[i + 1u]);
            const char *u8 = "\xEF\xBF\xBD";
            switch (pair) {
                case 0xBEB2u: u8 = "\xE9\x9D\x99"; break; /* 静 */
                case 0xC4ACu: u8 = "\xE9\xBB\x98"; break; /* 默 */
                case 0xB0B2u: u8 = "\xE5\xAE\x89"; break; /* 安 */
                case 0xD7B0u: u8 = "\xE8\xA3\x85"; break; /* 装 */
                case 0xD6D0u: u8 = "\xE4\xB8\xAD"; break; /* 中 */
                case 0xCEC4u: u8 = "\xE6\x96\x87"; break; /* 文 */
                default: break;
            }
            if (out + 3u > dst_cap) break;
            memcpy(dst + out, u8, 3u);
            out += 3u;
            i += 2u;
            continue;
        }
        if (out + 3u > dst_cap) break;
        memcpy(dst + out, "\xEF\xBF\xBD", 3u);
        out += 3u;
        i += 1u;
    }
    return out;
}

/* Mock CP1252 (Spanish/Western European) single-byte decoder. */
static size_t mock_cp1252_decode(const uint8_t *src, size_t src_len,
                                 uint8_t *dst, size_t dst_cap, void *ctx) {
    size_t i = 0u;
    size_t out = 0u;
    (void) ctx;
    for (i = 0u; i < src_len; i++) {
        uint8_t b = src[i];
        if (b < 0x80u) {
            if (out + 1u > dst_cap) break;
            dst[out++] = b;
        } else if (b == 0x80u) {
            /* Euro sign € = U+20AC (3-byte UTF-8) */
            if (out + 3u > dst_cap) break;
            dst[out++] = 0xE2u;
            dst[out++] = 0x82u;
            dst[out++] = 0xACu;
        } else {
            /* ISO-8859-1 / CP1252 0xA0..0xFF maps directly to U+00A0..U+00FF */
            if (out + 2u > dst_cap) break;
            dst[out++] = (uint8_t) (0xC0u | (b >> 6));
            dst[out++] = (uint8_t) (0x80u | (b & 0x3Fu));
        }
    }
    return out;
}

static size_t drain_all(opslet_win_out_norm_t *n, uint8_t *dst, size_t dst_cap, size_t step) {
    size_t total = 0u;
    for (;;) {
        size_t req = (dst_cap - total < step) ? (dst_cap - total) : step;
        size_t got;
        if (req == 0u) {
            break;
        }
        got = opslet_win_out_norm_drain(n, dst + total, req);
        if (got == 0u) {
            break;
        }
        total += got;
    }
    return total;
}

static void test_out_norm_utf8_passthrough(void) {
    static const uint8_t input[] =
        "hello \xE4\xBD\xA0\xE5\xA5\xBD \xC2\xA1Hola se\xC3\xB1or! \xF0\x9F\x9A\x80\x00end\n";
    const size_t input_len = sizeof(input) - 1u;
    size_t step;

    for (step = 1u; step <= 5u; step++) {
        opslet_win_out_norm_t norm;
        uint8_t out[256];
        size_t out_len = 0u;
        size_t pos = 0u;

        opslet_win_out_norm_init(&norm, true, mock_gbk_decode, mock_gbk_is_lead, NULL);
        while (pos < input_len) {
            size_t chunk = (input_len - pos < step) ? (input_len - pos) : step;
            opslet_win_out_norm_feed(&norm, input + pos, chunk);
            out_len += drain_all(&norm, out + out_len, sizeof(out) - out_len, 64u);
            pos += chunk;
        }
        opslet_win_out_norm_flush_tail(&norm);
        out_len += drain_all(&norm, out + out_len, sizeof(out) - out_len, 64u);
        CHECK_INT_EQ(out_len, input_len);
        CHECK(memcmp(out, input, input_len) == 0);
    }
}

static void test_out_norm_gbk_dbcs_and_collision(void) {
    /* "静默安装\r\n" in GBK where 0xC4 0xAC ("默") collides with valid 2-byte UTF-8 U+012C */
    static const uint8_t gbk_line[] = {
        0xBEu, 0xB2u, 0xC4u, 0xACu, 0xB0u, 0xB2u, 0xD7u, 0xB0u, '\r', '\n'
    };
    static const char expected_u8[] = "\xE9\x9D\x99\xE9\xBB\x98\xE5\xAE\x89\xE8\xA3\x85\r\n";
    opslet_win_out_norm_t norm;
    uint8_t out[256];
    size_t out_len = 0u;

    /* 1. Whole line at once */
    opslet_win_out_norm_init(&norm, true, mock_gbk_decode, mock_gbk_is_lead, NULL);
    opslet_win_out_norm_feed(&norm, gbk_line, sizeof(gbk_line));
    out_len = drain_all(&norm, out, sizeof(out) - 1u, 128u);
    out[out_len] = '\0';
    CHECK_STR_EQ((const char *) out, expected_u8);

    /* 2. Same line split right before colliding "默" (C4 AC), followed by a UTF-8 next line */
    opslet_win_out_norm_init(&norm, true, mock_gbk_decode, mock_gbk_is_lead, NULL);
    out_len = 0u;
    opslet_win_out_norm_feed(&norm, gbk_line, 2u); /* "静" (no \n -> sets line_is_legacy) */
    out_len += drain_all(&norm, out + out_len, sizeof(out) - 1u - out_len, 128u);
    CHECK_INT_EQ(out_len, 3); /* Immediately flushed without waiting for \n */
    opslet_win_out_norm_feed(&norm, gbk_line + 2u, sizeof(gbk_line) - 2u); /* "默安装\r\n" */
    out_len += drain_all(&norm, out + out_len, sizeof(out) - 1u - out_len, 128u);
    out[out_len] = '\0';
    CHECK_STR_EQ((const char *) out, expected_u8);
    CHECK(!norm.line_is_legacy); /* Reset after \n */

    /* Next line in UTF-8 passes through untouched */
    {
        static const char next_u8[] = "\xE4\xBD\xA0\xE5\xA5\xBD\n";
        opslet_win_out_norm_feed(&norm, (const uint8_t *) next_u8, strlen(next_u8));
        out_len = drain_all(&norm, out, sizeof(out) - 1u, 128u);
        out[out_len] = '\0';
        CHECK_STR_EQ((const char *) out, next_u8);
    }

    /* 3. DBCS character split across chunk boundary: "中文" (D6 | D0 CE C4) */
    {
        static const uint8_t c1[] = { 0xBEu, 0xB2u, 0xD6u }; /* "静" + lead byte of "中" */
        static const uint8_t c2[] = { 0xD0u, 0xCEu, 0xC4u, '\n' }; /* trail of "中" + "文\n" */
        opslet_win_out_norm_init(&norm, true, mock_gbk_decode, mock_gbk_is_lead, NULL);
        out_len = 0u;
        opslet_win_out_norm_feed(&norm, c1, sizeof(c1));
        CHECK_INT_EQ(norm.tail_len, 1);
        out_len += drain_all(&norm, out + out_len, sizeof(out) - 1u - out_len, 128u);
        opslet_win_out_norm_feed(&norm, c2, sizeof(c2));
        CHECK_INT_EQ(norm.tail_len, 0);
        out_len += drain_all(&norm, out + out_len, sizeof(out) - 1u - out_len, 128u);
        out[out_len] = '\0';
        CHECK_STR_EQ((const char *) out, "\xE9\x9D\x99\xE4\xB8\xAD\xE6\x96\x87\n");
    }
}

static void test_out_norm_spanish_cp1252(void) {
    /* "Configuración IP: ¡Hola señor!\r\n" in CP1252 */
    static const uint8_t es_cp1252[] = {
        'C','o','n','f','i','g','u','r','a','c','i', 0xF3u, 'n', ' ',
        'I','P',':',' ', 0xA1u, 'H','o','l','a',' ','s','e', 0xF1u, 'o','r','!', '\r', '\n'
    };
    static const char expected_es[] =
        "Configuraci\xC3\xB3n IP: \xC2\xA1Hola se\xC3\xB1or!\r\n";
    opslet_win_out_norm_t norm;
    uint8_t out[256];
    size_t out_len;

    opslet_win_out_norm_init(&norm, false, mock_cp1252_decode, NULL, NULL);
    opslet_win_out_norm_feed(&norm, es_cp1252, sizeof(es_cp1252));
    out_len = drain_all(&norm, out, sizeof(out) - 1u, 128u);
    out[out_len] = '\0';
    CHECK_STR_EQ((const char *) out, expected_es);

    /* Interactive Spanish prompt without newline flushes immediately */
    {
        static const uint8_t prompt[] = { 'C','o','n','t','r','a','s','e', 0xF1u, 'a', ':', ' ' };
        opslet_win_out_norm_init(&norm, false, mock_cp1252_decode, NULL, NULL);
        opslet_win_out_norm_feed(&norm, prompt, sizeof(prompt));
        CHECK_INT_EQ(norm.tail_len, 0);
        out_len = drain_all(&norm, out, sizeof(out) - 1u, 128u);
        out[out_len] = '\0';
        CHECK_STR_EQ((const char *) out, "Contrase\xC3\xB1" "a: ");
    }

    /* Lone CP1252 0xE4 ('ä', also a valid 3-byte UTF-8 lead byte) held then flushed on timeout/EOF */
    {
        static const uint8_t lone_ae[] = { 0xE4u };
        opslet_win_out_norm_init(&norm, false, mock_cp1252_decode, NULL, NULL);
        opslet_win_out_norm_feed(&norm, lone_ae, sizeof(lone_ae));
        CHECK_INT_EQ(norm.tail_len, 1);
        CHECK_INT_EQ(drain_all(&norm, out, sizeof(out), 64u), 0);
        opslet_win_out_norm_flush_tail(&norm);
        out_len = drain_all(&norm, out, sizeof(out) - 1u, 64u);
        out[out_len] = '\0';
        CHECK_STR_EQ((const char *) out, "\xC3\xA4");
    }
}

static void test_out_norm_utf8_system_and_expansion(void) {
    opslet_win_out_norm_t norm;
    uint8_t raw[OPSLET_WIN_NORM_RAW_CHUNK];
    uint8_t out[OPSLET_WIN_NORM_OUT_CAP];
    size_t out_len;
    size_t i;

    /* 1. Global UTF-8 mode (decode_legacy == NULL): malformed bytes -> U+FFFD */
    {
        static const uint8_t bad[] = { 'a', 0xFFu, '\xE4', '\xB8', '\xAD', '\n' };
        opslet_win_out_norm_init(&norm, false, NULL, NULL, NULL);
        opslet_win_out_norm_feed(&norm, bad, sizeof(bad));
        out_len = drain_all(&norm, out, sizeof(out) - 1u, 64u);
        out[out_len] = '\0';
        CHECK_STR_EQ((const char *) out, "a\xEF\xBF\xBD\xE4\xB8\xAD\n");
    }

    /* 2. Max 3x expansion (4096 CP1252 Euro signs -> 12288 UTF-8 bytes) drained in 512B slices */
    memset(raw, 0x80, sizeof(raw));
    opslet_win_out_norm_init(&norm, false, mock_cp1252_decode, NULL, NULL);
    opslet_win_out_norm_feed(&norm, raw, sizeof(raw));
    out_len = drain_all(&norm, out, sizeof(out), 512u);
    CHECK_INT_EQ(out_len, OPSLET_WIN_NORM_RAW_CHUNK * 3u);
    for (i = 0u; i < OPSLET_WIN_NORM_RAW_CHUNK; i++) {
        if (out[i * 3u] != 0xE2u || out[i * 3u + 1u] != 0x82u || out[i * 3u + 2u] != 0xACu) {
            CHECK(false);
            break;
        }
    }
}

static void test_utf8_to_u16_stream(void) {
    /* "A中ñ🚀" = U+0041, U+4E2D, U+00F1, U+1F680 (D83D DE80) */
    static const uint8_t src[] = {
        'A', 0xE4u, 0xB8u, 0xADu, 0xC3u, 0xB1u, 0xF0u, 0x9Fu, 0x9Au, 0x80u
    };
    static const uint16_t expected[] = {
        0x0041u, 0x4E2Du, 0x00F1u, 0xD83Du, 0xDE80u
    };
    opslet_utf8_to_u16_stream_t st;
    uint16_t dst[16];
    size_t out_n = 0u;
    size_t i;

    /* Feed 1 byte at a time */
    opslet_utf8_to_u16_init(&st);
    for (i = 0u; i < sizeof(src); i++) {
        size_t consumed = 0u;
        size_t w = opslet_utf8_to_u16_feed(&st, src + i, 1u, &consumed,
                                           dst + out_n, (sizeof(dst) / sizeof(dst[0])) - out_n);
        CHECK_INT_EQ(consumed, 1);
        out_n += w;
    }
    CHECK_INT_EQ(st.tail_len, 0);
    CHECK_INT_EQ(out_n, 5);
    CHECK(memcmp(dst, expected, sizeof(expected)) == 0);

    /* Feed whole buffer into tiny dst_cap = 3 (forces split before surrogate pair) */
    opslet_utf8_to_u16_init(&st);
    out_n = 0u;
    i = 0u;
    while (i < sizeof(src)) {
        uint16_t small_dst[3];
        size_t consumed = 0u;
        size_t w = opslet_utf8_to_u16_feed(&st, src + i, sizeof(src) - i, &consumed, small_dst, 3u);
        CHECK(consumed > 0u || w > 0u);
        memcpy(dst + out_n, small_dst, w * sizeof(uint16_t));
        out_n += w;
        i += consumed;
    }
    CHECK_INT_EQ(out_n, 5);
    CHECK(memcmp(dst, expected, sizeof(expected)) == 0);

    /* Invalid byte + trailing incomplete sequence flush -> U+FFFD */
    {
        static const uint8_t bad[] = { 0xFFu, 'Z', 0xE4u, 0xB8u };
        size_t consumed = 0u;
        opslet_utf8_to_u16_init(&st);
        out_n = opslet_utf8_to_u16_feed(&st, bad, sizeof(bad), &consumed, dst, 16u);
        CHECK_INT_EQ(consumed, sizeof(bad));
        CHECK_INT_EQ(out_n, 2);
        CHECK_INT_EQ(dst[0], 0xFFFDu);
        CHECK_INT_EQ(dst[1], 'Z');
        CHECK_INT_EQ(st.tail_len, 2);
        out_n = opslet_utf8_to_u16_flush(&st, dst, 16u);
        CHECK_INT_EQ(out_n, 2);
        CHECK_INT_EQ(dst[0], 0xFFFDu);
        CHECK_INT_EQ(dst[1], 0xFFFDu);
        CHECK_INT_EQ(st.tail_len, 0);
    }
}

static void test_pal_args_and_getenv(void) {
    char *fake_argv[3] = { "prog", "--flag", NULL };
    int out_argc = 0;
    char **out_argv = NULL;
    char buf[8];

    CHECK_INT_EQ(pal_args_utf8_init(2, fake_argv, &out_argc, &out_argv), 0);
    CHECK(out_argc >= 0 && out_argv != NULL);
    pal_args_utf8_free(out_argc, out_argv);

    CHECK_INT_EQ(pal_getenv_utf8("OPSLET_TEST_UNSET_VAR_9F2A1B", buf, sizeof(buf)), 0);
    CHECK_STR_EQ(buf, "");
    CHECK_INT_EQ(pal_getenv_utf8(NULL, buf, sizeof(buf)), -1);
    CHECK_INT_EQ(pal_getenv_utf8("PATH", buf, 0u), -1);

    /* PATH is normally set and longer than 4 bytes; verify -2 truncation contract if present */
    {
        int rc = pal_getenv_utf8("PATH", buf, 4u);
        CHECK(rc == 0 || rc == 1 || rc == -2);
        if (rc == -2) {
            CHECK(buf[0] != '\0');
        }
    }
}

int main(void) {
    test_cmdline_u16();
    test_out_norm_utf8_passthrough();
    test_out_norm_gbk_dbcs_and_collision();
    test_out_norm_spanish_cp1252();
    test_out_norm_utf8_system_and_expansion();
    test_utf8_to_u16_stream();
    test_pal_args_and_getenv();

    if (g_failures != 0) {
        fprintf(stderr, "FAILED: %d/%d checks failed\n", g_failures, g_checks);
        return 1;
    }
    printf("PASS: %d checks\n", g_checks);
    return 0;
}
