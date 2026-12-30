/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#else
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "opslet/log.h"

#include "opslet/fmt.h"
#include "opslet/pal.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/* Fixed stack buffer: hot path performs no heap allocation. */
#define OPSLET_LOG_LINE_CAP 1024u

/* Default to info, but never above what was compiled in. */
#define OPSLET_LOG_DEFAULT_LEVEL \
    ((OPSLET_LOG_MAX_LEVEL < OPSLET_LOG_INFO) ? (int) OPSLET_LOG_MAX_LEVEL : (int) OPSLET_LOG_INFO)

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__STDC_NO_ATOMICS__)
#include <stdatomic.h>
static _Atomic int g_log_level = OPSLET_LOG_DEFAULT_LEVEL;

static int log_level_load(void) {
    return atomic_load_explicit(&g_log_level, memory_order_relaxed);
}

static void log_level_store(int v) {
    atomic_store_explicit(&g_log_level, v, memory_order_relaxed);
}
#elif defined(__GNUC__) || defined(__clang__)
static int g_log_level = OPSLET_LOG_DEFAULT_LEVEL;

static int log_level_load(void) {
    return __atomic_load_n(&g_log_level, __ATOMIC_RELAXED);
}

static void log_level_store(int v) {
    __atomic_store_n(&g_log_level, v, __ATOMIC_RELAXED);
}
#elif defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
static volatile LONG g_log_level = (LONG) OPSLET_LOG_DEFAULT_LEVEL;

static int log_level_load(void) {
    return (int) InterlockedCompareExchange(&g_log_level, 0, 0);
}

static void log_level_store(int v) {
    (void) InterlockedExchange(&g_log_level, (LONG) v);
}
#else
static volatile int g_log_level = OPSLET_LOG_DEFAULT_LEVEL;

static int log_level_load(void) {
    return g_log_level;
}

static void log_level_store(int v) {
    g_log_level = v;
}
#endif

static pal_mutex_t *g_log_mu = NULL;

static const char *const k_level_names[] = {
    "OFF", "ERROR", "WARN", "INFO", "DEBUG",
};

/* ASCII-only case folding; avoids locale-dependent ctype behaviour. */
static char log_ascii_lower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char) (c - 'A' + 'a');
    }
    return c;
}

static bool log_name_ieq(const char *a, size_t a_len, const char *b) {
    size_t i;
    for (i = 0; i < a_len; i++) {
        if (b[i] == '\0' || log_ascii_lower(a[i]) != log_ascii_lower(b[i])) {
            return false;
        }
    }
    return b[a_len] == '\0';
}

void opslet_log_init(opslet_log_level_t level) {
    if (g_log_mu == NULL) {
        pal_mutex_t *mu = NULL;
        if (pal_mutex_init(&mu) == 0) {
            g_log_mu = mu;
        }
        /* On failure keep g_log_mu == NULL: writes degrade to unlocked output. */
    }
    opslet_log_set_level(level);
}

void opslet_log_shutdown(void) {
    if (g_log_mu != NULL) {
        pal_mutex_destroy(g_log_mu);
        g_log_mu = NULL;
    }
}

void opslet_log_set_level(opslet_log_level_t level) {
    int v = (int) level;
    if (v < (int) OPSLET_LOG_OFF) {
        v = (int) OPSLET_LOG_OFF;
    }
    if (v > (int) OPSLET_LOG_MAX_LEVEL) {
        v = (int) OPSLET_LOG_MAX_LEVEL;
    }
    log_level_store(v);
}

opslet_log_level_t opslet_log_get_level(void) {
    return (opslet_log_level_t) log_level_load();
}

bool opslet_log_enabled(opslet_log_level_t level) {
    return (int) level > (int) OPSLET_LOG_OFF && (int) level <= log_level_load();
}

bool opslet_log_parse_level(const char *str, opslet_log_level_t *out_level) {
    const char *p;
    size_t len;

    if (str == NULL || out_level == NULL) {
        return false;
    }
    p = str;
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    len = strlen(p);
    while (len > 0u && (p[len - 1u] == ' ' || p[len - 1u] == '\t')) {
        len--;
    }
    if (len == 0u) {
        return false;
    }

    if (log_name_ieq(p, len, "off") || log_name_ieq(p, len, "none")) {
        *out_level = OPSLET_LOG_OFF;
    } else if (log_name_ieq(p, len, "error")) {
        *out_level = OPSLET_LOG_ERROR;
    } else if (log_name_ieq(p, len, "warn") || log_name_ieq(p, len, "warning")) {
        *out_level = OPSLET_LOG_WARN;
    } else if (log_name_ieq(p, len, "info")) {
        *out_level = OPSLET_LOG_INFO;
    } else if (log_name_ieq(p, len, "debug")) {
        *out_level = OPSLET_LOG_DEBUG;
    } else {
        return false;
    }
    return true;
}

const char *opslet_log_level_name(opslet_log_level_t level) {
    if ((int) level < 0 || (int) level >= (int) (sizeof(k_level_names) / sizeof(k_level_names[0]))) {
        return "UNKNOWN";
    }
    return k_level_names[(int) level];
}

static void log_put_u2(char *p, unsigned v) {
    p[0] = (char) ('0' + (char) ((v / 10u) % 10u));
    p[1] = (char) ('0' + (char) (v % 10u));
}

static void log_put_u3(char *p, unsigned v) {
    p[0] = (char) ('0' + (char) ((v / 100u) % 10u));
    p[1] = (char) ('0' + (char) ((v / 10u) % 10u));
    p[2] = (char) ('0' + (char) (v % 10u));
}

static void log_put_u4(char *p, unsigned v) {
    p[0] = (char) ('0' + (char) ((v / 1000u) % 10u));
    p[1] = (char) ('0' + (char) ((v / 100u) % 10u));
    p[2] = (char) ('0' + (char) ((v / 10u) % 10u));
    p[3] = (char) ('0' + (char) (v % 10u));
}

/* Howard Hinnant's days-from-civil inverse: proleptic Gregorian calendar. */
static void log_civil_from_days(int64_t days, int64_t *out_year,
                                unsigned *out_month, unsigned *out_day) {
    int64_t z = days + 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned) (z - era * 146097);
    unsigned yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    int64_t y = (int64_t) yoe + era * 400;
    unsigned doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    unsigned mp = (5u * doy + 2u) / 153u;
    unsigned d = doy - (153u * mp + 2u) / 5u + 1u;
    unsigned m = (mp < 10u) ? (mp + 3u) : (mp - 9u);

    *out_year = y + ((m <= 2u) ? 1 : 0);
    *out_month = m;
    *out_day = d;
}

void opslet_log_format_utc_ms(uint64_t wall_ms, char *out, size_t out_cap) {
    static const char k_epoch[] = "1970-01-01T00:00:00.000Z";
    static const char k_max[] = "9999-12-31T23:59:59.999Z";
    uint64_t sec;
    int64_t days;
    int64_t year = 0;
    unsigned month = 1u;
    unsigned day = 1u;
    unsigned rem;
    unsigned hh;
    unsigned mi;
    unsigned ss;
    unsigned msec;

    if (out == NULL || out_cap == 0u) {
        return;
    }
    if (out_cap < 25u) {
        out[0] = '\0';
        return;
    }

    msec = (unsigned) (wall_ms % 1000ULL);
    sec = wall_ms / 1000ULL;
    days = (int64_t) (sec / 86400ULL);
    rem = (unsigned) (sec % 86400ULL);
    hh = rem / 3600u;
    mi = (rem % 3600u) / 60u;
    ss = rem % 60u;

    log_civil_from_days(days, &year, &month, &day);
    if (year < 1970) {
        memcpy(out, k_epoch, sizeof(k_epoch));
        return;
    }
    if (year > 9999) {
        memcpy(out, k_max, sizeof(k_max));
        return;
    }

    log_put_u4(out, (unsigned) year);
    out[4] = '-';
    log_put_u2(out + 5, month);
    out[7] = '-';
    log_put_u2(out + 8, day);
    out[10] = 'T';
    log_put_u2(out + 11, hh);
    out[13] = ':';
    log_put_u2(out + 14, mi);
    out[16] = ':';
    log_put_u2(out + 17, ss);
    out[19] = '.';
    log_put_u3(out + 20, msec);
    out[23] = 'Z';
    out[24] = '\0';
}

void opslet_log_sanitize_inplace(char *buf, size_t len) {
    size_t i;
    if (buf == NULL) {
        return;
    }
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char) buf[i];
        if (c < 0x20u || c == 0x7Fu) {
            buf[i] = ' ';
        }
    }
}

void opslet_log_redact_url(const char *url, char *out, size_t out_cap) {
    size_t orig_len;
    size_t copy_len;
    size_t scheme_end = 0u;
    size_t auth_start;
    size_t auth_end;
    size_t at = 0u;
    size_t i;
    bool has_scheme = false;
    bool has_userinfo = false;

    if (out == NULL || out_cap == 0u) {
        return;
    }
    if (url == NULL) {
        out[0] = '\0';
        return;
    }

    /* Locate the userinfo on the *original* string: truncating first would hide
     * the '@' whenever out_cap falls inside the credentials, leaking them. */
    orig_len = strlen(url);
    for (i = 0u; i + 3u <= orig_len; i++) {
        if (url[i] == ':' && url[i + 1u] == '/' && url[i + 2u] == '/') {
            scheme_end = i;
            has_scheme = true;
            break;
        }
    }
    if (has_scheme) {
        auth_start = scheme_end + 3u;
        auth_end = auth_start;
        while (auth_end < orig_len && url[auth_end] != '/' &&
               url[auth_end] != '?' && url[auth_end] != '#') {
            auth_end++;
        }
        for (i = auth_start; i < auth_end; i++) {
            if (url[i] == '@') {
                at = i;
                has_userinfo = true;
            }
        }
    }

    copy_len = (orig_len < out_cap) ? orig_len : (out_cap - 1u);
    memcpy(out, url, copy_len);
    out[copy_len] = '\0';

    if (!has_scheme || !has_userinfo || at <= auth_start) {
        return;
    }
    for (i = auth_start; i < at && i < copy_len; i++) {
        out[i] = '*';
    }
}

void opslet_log_write(opslet_log_level_t level,
                      const char *module,
                      const char *fmt, ...) {
#if OPSLET_LOG_MAX_LEVEL == 0
    (void) level;
    (void) module;
    (void) fmt;
#else
    static const char k_fmt_err[] = "<format error>";
    char line[OPSLET_LOG_LINE_CAP];
    char ts[32];
    const char *lname = opslet_log_level_name(level);
    const char *mod = (module != NULL && module[0] != '\0') ? module : "core";
    size_t body_off;
    size_t total;
    int pn;
    int n;
    va_list ap;

    /* Guard runtime filtering too: a direct call must not bypass --log-level
     * (or the forced-off path used by `opsctl --json`). */
    if (!opslet_log_enabled(level) || (int) level > (int) OPSLET_LOG_MAX_LEVEL) {
        return;
    }

    opslet_log_format_utc_ms(pal_wall_time_ms(), ts, sizeof(ts));
    pn = opslet_snprintf(line, sizeof(line), "%s %s [%s] ", ts, lname, mod);
    /* Reserve room for the "<format error>" fallback plus trailing '\n'
     * (and the 3-byte "..." truncation suffix). */
    if (pn < 0 || (size_t) pn >= sizeof(line) - sizeof(k_fmt_err)) {
        return;
    }
    body_off = (size_t) pn;
    {
        size_t avail = sizeof(line) - body_off - 1u; /* reserve one byte for '\n' */
        va_start(ap, fmt);
        n = opslet_vsnprintf(line + body_off, avail, fmt, ap);
        va_end(ap);
        if (n < 0) {
            size_t flen = sizeof(k_fmt_err) - 1u;
            if (flen > avail) {
                flen = avail;
            }
            memcpy(line + body_off, k_fmt_err, flen);
            total = body_off + flen;
        } else if ((size_t) n >= avail) {
            total = sizeof(line) - 1u;
            line[total - 3u] = '.';
            line[total - 2u] = '.';
            line[total - 1u] = '.';
        } else {
            total = body_off + (size_t) n;
        }
    }
    opslet_log_sanitize_inplace(line + body_off, total - body_off);
    line[total] = '\n';
    total++;

    if (g_log_mu != NULL) {
        pal_mutex_lock(g_log_mu);
    }
    (void) fwrite(line, 1u, total, stderr);
    (void) fflush(stderr);
    if (g_log_mu != NULL) {
        pal_mutex_unlock(g_log_mu);
    }
#endif
}
