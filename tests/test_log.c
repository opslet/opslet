/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <unistd.h>
#endif

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_failures++; \
    } \
} while (0)

#define CHECK_STR_EQ(a, b) do { \
    const char *_a = (a); \
    const char *_b = (b); \
    g_checks++; \
    if (_a == NULL || _b == NULL || strcmp(_a, _b) != 0) { \
        fprintf(stderr, "FAIL %s:%d: %s (\"%s\") != %s (\"%s\")\n", \
                __FILE__, __LINE__, #a, _a != NULL ? _a : "(null)", \
                #b, _b != NULL ? _b : "(null)"); \
        g_failures++; \
    } \
} while (0)

static void test_parse_level(void) {
    opslet_log_level_t lv = OPSLET_LOG_INFO;

    CHECK(opslet_log_parse_level("off", &lv) && lv == OPSLET_LOG_OFF);
    CHECK(opslet_log_parse_level("NONE", &lv) && lv == OPSLET_LOG_OFF);
    CHECK(opslet_log_parse_level("error", &lv) && lv == OPSLET_LOG_ERROR);
    CHECK(opslet_log_parse_level("WaRn", &lv) && lv == OPSLET_LOG_WARN);
    CHECK(opslet_log_parse_level("warning", &lv) && lv == OPSLET_LOG_WARN);
    CHECK(opslet_log_parse_level("INFO", &lv) && lv == OPSLET_LOG_INFO);
    CHECK(opslet_log_parse_level("  debug\t", &lv) && lv == OPSLET_LOG_DEBUG);

    CHECK(!opslet_log_parse_level("trace", &lv));
    CHECK(!opslet_log_parse_level("infoo", &lv));
    CHECK(!opslet_log_parse_level("", &lv));
    CHECK(!opslet_log_parse_level("   ", &lv));
    CHECK(!opslet_log_parse_level(NULL, &lv));
    CHECK(!opslet_log_parse_level("info", NULL));

    CHECK_STR_EQ(opslet_log_level_name(OPSLET_LOG_OFF), "OFF");
    CHECK_STR_EQ(opslet_log_level_name(OPSLET_LOG_ERROR), "ERROR");
    CHECK_STR_EQ(opslet_log_level_name(OPSLET_LOG_WARN), "WARN");
    CHECK_STR_EQ(opslet_log_level_name(OPSLET_LOG_INFO), "INFO");
    CHECK_STR_EQ(opslet_log_level_name(OPSLET_LOG_DEBUG), "DEBUG");
    CHECK_STR_EQ(opslet_log_level_name((opslet_log_level_t) 9), "UNKNOWN");
}

static void test_format_utc(void) {
    char buf[64];

    opslet_log_format_utc_ms(0ULL, buf, sizeof(buf));
    CHECK_STR_EQ(buf, "1970-01-01T00:00:00.000Z");

    opslet_log_format_utc_ms(1709164800123ULL, buf, sizeof(buf));
    CHECK_STR_EQ(buf, "2024-02-29T00:00:00.123Z");

    opslet_log_format_utc_ms(1740787200000ULL, buf, sizeof(buf));
    CHECK_STR_EQ(buf, "2025-03-01T00:00:00.000Z");

    /* 2100 is not a leap year (divisible by 100, not by 400). */
    opslet_log_format_utc_ms(4107542400000ULL, buf, sizeof(buf));
    CHECK_STR_EQ(buf, "2100-03-01T00:00:00.000Z");

    /* Beyond 32-bit time_t. */
    opslet_log_format_utc_ms(2147483648000ULL, buf, sizeof(buf));
    CHECK_STR_EQ(buf, "2038-01-19T03:14:08.000Z");

    opslet_log_format_utc_ms(253402300799999ULL, buf, sizeof(buf));
    CHECK_STR_EQ(buf, "9999-12-31T23:59:59.999Z");

    /* Year beyond formatter range clamps instead of overflowing. */
    opslet_log_format_utc_ms(~(uint64_t) 0, buf, sizeof(buf));
    CHECK_STR_EQ(buf, "9999-12-31T23:59:59.999Z");

    memset(buf, 'x', sizeof(buf));
    opslet_log_format_utc_ms(0ULL, buf, 10u);
    CHECK(buf[0] == '\0');
}

static void test_sanitize(void) {
    char buf[] = "a\rb\nc\td\x1b" "e\x7f" "f";
    char utf8[] = "\xe4\xb8\xad\xe6\x96\x87ok";

    opslet_log_sanitize_inplace(buf, strlen(buf));
    CHECK_STR_EQ(buf, "a b c d e f");

    opslet_log_sanitize_inplace(utf8, strlen(utf8));
    CHECK_STR_EQ(utf8, "\xe4\xb8\xad\xe6\x96\x87ok");

    opslet_log_sanitize_inplace(NULL, 3u);
}

static void test_redact_url(void) {
    char buf[128];

    opslet_log_redact_url("http://user:pass@host:8080/x", buf, sizeof(buf));
    CHECK_STR_EQ(buf, "http://*********@host:8080/x");

    opslet_log_redact_url("mqtt://u@127.0.0.1:1883", buf, sizeof(buf));
    CHECK_STR_EQ(buf, "mqtt://*@127.0.0.1:1883");

    opslet_log_redact_url("http://host:8380/v1/rpc", buf, sizeof(buf));
    CHECK_STR_EQ(buf, "http://host:8380/v1/rpc");

    opslet_log_redact_url("ws://host/v1/ws", buf, sizeof(buf));
    CHECK_STR_EQ(buf, "ws://host/v1/ws");

    opslet_log_redact_url("not-a-url", buf, sizeof(buf));
    CHECK_STR_EQ(buf, "not-a-url");

    /* '@' after the path separator is not userinfo. */
    opslet_log_redact_url("http://host/a@b", buf, sizeof(buf));
    CHECK_STR_EQ(buf, "http://host/a@b");

    opslet_log_redact_url(NULL, buf, sizeof(buf));
    CHECK(buf[0] == '\0');

    opslet_log_redact_url("http://user:pass@host/x", buf, 8u);
    CHECK(strlen(buf) == 7u);

    /* Truncation that lands inside the credentials must still mask them. */
    opslet_log_redact_url("http://user:secretpass@host/x", buf, 12u);
    CHECK_STR_EQ(buf, "http://****");
    opslet_log_redact_url("http://user:secretpass@host/x", buf, 15u);
    CHECK_STR_EQ(buf, "http://*******");
    CHECK(strstr(buf, "user") == NULL);
    CHECK(strstr(buf, "secret") == NULL);
}

static void test_level_filter_and_clamp(void) {
    opslet_log_init(OPSLET_LOG_INFO);
#if OPSLET_LOG_MAX_LEVEL >= 3
    CHECK(opslet_log_get_level() == OPSLET_LOG_INFO);
    CHECK(opslet_log_enabled(OPSLET_LOG_ERROR));
    CHECK(opslet_log_enabled(OPSLET_LOG_INFO));
    CHECK(!opslet_log_enabled(OPSLET_LOG_DEBUG));
    CHECK(!opslet_log_enabled(OPSLET_LOG_OFF));
#else
    CHECK(opslet_log_get_level() == (opslet_log_level_t) OPSLET_LOG_MAX_LEVEL);
    CHECK(!opslet_log_enabled(OPSLET_LOG_INFO));
#endif

#if OPSLET_LOG_MAX_LEVEL >= 4
    opslet_log_set_level(OPSLET_LOG_DEBUG);
    CHECK(opslet_log_get_level() == OPSLET_LOG_DEBUG);
    CHECK(opslet_log_enabled(OPSLET_LOG_DEBUG));
#else
    opslet_log_set_level(OPSLET_LOG_DEBUG);
    CHECK(opslet_log_get_level() == (opslet_log_level_t) OPSLET_LOG_MAX_LEVEL);
#endif

    opslet_log_set_level((opslet_log_level_t) 99);
    CHECK(opslet_log_get_level() == (opslet_log_level_t) OPSLET_LOG_MAX_LEVEL);

    opslet_log_set_level((opslet_log_level_t) -1);
    CHECK(opslet_log_get_level() == OPSLET_LOG_OFF);
    CHECK(!opslet_log_enabled(OPSLET_LOG_ERROR));

    /* Idempotent lifecycle with graceful NULL-mutex fallback. */
    opslet_log_init(OPSLET_LOG_INFO);
    opslet_log_shutdown();
    opslet_log_shutdown();
#if OPSLET_LOG_MAX_LEVEL >= 3
    CHECK(opslet_log_get_level() == OPSLET_LOG_INFO);
#else
    CHECK(opslet_log_get_level() == (opslet_log_level_t) OPSLET_LOG_MAX_LEVEL);
#endif
}

#if !defined(_WIN32) && OPSLET_LOG_MAX_LEVEL >= 3
/* Capture stderr into a temporary FILE and return the number of bytes read. */
static size_t capture_log(size_t message_len, char *out, size_t out_cap) {
    FILE *tmp = tmpfile();
    int saved_fd;
    size_t got = 0u;
    char *msg;

    if (tmp == NULL) {
        return 0u;
    }
    saved_fd = dup(fileno(stderr));
    if (saved_fd < 0) {
        fclose(tmp);
        return 0u;
    }
    if (dup2(fileno(tmp), fileno(stderr)) < 0) {
        (void) close(saved_fd);
        fclose(tmp);
        return 0u;
    }

    msg = (char *) malloc(message_len + 1u);
    if (msg != NULL) {
        memset(msg, 'A', message_len);
        msg[message_len] = '\0';
        opslet_log_write(OPSLET_LOG_INFO, "unit-test", "%s", msg);
        free(msg);
    }

    (void) fflush(stderr);
    if (dup2(saved_fd, fileno(stderr)) < 0) {
        /* Keep going: the saved descriptor is still closed below. */
    }
    (void) close(saved_fd);
    rewind(tmp);
    if (out != NULL && out_cap > 0u) {
        got = fread(out, 1u, out_cap - 1u, tmp);
        out[got] = '\0';
    }
    fclose(tmp);
    return got;
}

static void test_write_truncation(void) {
    char buf[2048];
    size_t n;

    opslet_log_init(OPSLET_LOG_INFO);
    n = capture_log(4000u, buf, sizeof(buf));

    CHECK(n > 0u);
    CHECK(n <= 1024u);
    CHECK(n >= 4u && buf[n - 1u] == '\n');
    CHECK(n >= 4u && buf[n - 2u] == '.' && buf[n - 3u] == '.' && buf[n - 4u] == '.');
    CHECK(strncmp(buf, "20", 2u) == 0);
    CHECK(strstr(buf, " INFO [unit-test] ") != NULL);
    CHECK(strstr(buf, "\r") == NULL && strstr(buf, "\n") != NULL);

    /* Control characters in the message body are neutralised in-place. */
    n = capture_log(3u, buf, sizeof(buf));
    CHECK(n > 0u && n <= 1024u);
}

/* A direct opslet_log_write() call must honour the runtime level as well. */
static void test_write_respects_runtime_level(void) {
    char buf[256];
    size_t n;

    opslet_log_init(OPSLET_LOG_OFF);
    n = capture_log(8u, buf, sizeof(buf));
    CHECK(n == 0u);

    opslet_log_set_level(OPSLET_LOG_INFO);
    n = capture_log(8u, buf, sizeof(buf));
    CHECK(n > 0u);
}

static void test_write_sanitizes_body(void) {
    char buf[2048];
    size_t n;
    FILE *tmp = tmpfile();
    int saved_fd;

    if (tmp == NULL) {
        return;
    }
    saved_fd = dup(fileno(stderr));
    if (saved_fd < 0) {
        fclose(tmp);
        return;
    }
    if (dup2(fileno(tmp), fileno(stderr)) < 0) {
        (void) close(saved_fd);
        fclose(tmp);
        return;
    }
    opslet_log_init(OPSLET_LOG_INFO);
    opslet_log_write(OPSLET_LOG_WARN, "unit-test", "a\rb\nc%c", 0x1b);
    (void) fflush(stderr);
    if (dup2(saved_fd, fileno(stderr)) < 0) {
        /* Ignore: descriptor still gets closed below. */
    }
    (void) close(saved_fd);
    rewind(tmp);
    n = fread(buf, 1u, sizeof(buf) - 1u, tmp);
    buf[n] = '\0';
    fclose(tmp);

    CHECK(n > 0u);
    CHECK(strstr(buf, " WARN [unit-test] a b c \n") != NULL);
    CHECK(strstr(buf, "\r") == NULL);
}
#endif

int main(void) {
    test_parse_level();
    test_format_utc();
    test_sanitize();
    test_redact_url();
    test_level_filter_and_clamp();
#if !defined(_WIN32) && OPSLET_LOG_MAX_LEVEL >= 3
    test_write_truncation();
    test_write_respects_runtime_level();
    test_write_sanitizes_body();
#endif
    opslet_log_shutdown();

    if (g_failures != 0) {
        fprintf(stderr, "FAILED: %d/%d checks failed\n", g_failures, g_checks);
        return 1;
    }
    printf("PASS: %d checks\n", g_checks);
    return 0;
}
