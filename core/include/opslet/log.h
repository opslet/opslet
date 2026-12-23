/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_LOG_H
#define OPSLET_LOG_H

#include "opslet/config_defs.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Log levels, monotonically ordered by verbosity. */
typedef enum {
    OPSLET_LOG_OFF   = 0,
    OPSLET_LOG_ERROR = 1,
    OPSLET_LOG_WARN  = 2,
    OPSLET_LOG_INFO  = 3,
    OPSLET_LOG_DEBUG = 4,
} opslet_log_level_t;

#ifndef OPSLET_LOG_MAX_LEVEL
#define OPSLET_LOG_MAX_LEVEL OPSLET_LOG_DEBUG
#endif

#if defined(__MINGW32__) && !defined(__clang__) && \
    defined(__USE_MINGW_ANSI_STDIO) && (__USE_MINGW_ANSI_STDIO + 0)
#define OPSLET_LOG_PRINTF_ATTR(fmt_idx, arg_idx) \
    __attribute__((format(gnu_printf, fmt_idx, arg_idx)))
#elif defined(__GNUC__) || defined(__clang__)
#define OPSLET_LOG_PRINTF_ATTR(fmt_idx, arg_idx) \
    __attribute__((format(printf, fmt_idx, arg_idx)))
#else
#define OPSLET_LOG_PRINTF_ATTR(fmt_idx, arg_idx)
#endif

/* Lifecycle: init while single-threaded and before any worker starts;
 * shutdown only after every worker thread has been joined. Both are idempotent.
 * When the internal mutex could not be created, writes degrade to unlocked. */
void opslet_log_init(opslet_log_level_t level);
void opslet_log_shutdown(void);

/* Runtime level access (clamped to [OPSLET_LOG_OFF, OPSLET_LOG_MAX_LEVEL]). */
void opslet_log_set_level(opslet_log_level_t level);
opslet_log_level_t opslet_log_get_level(void);
bool opslet_log_enabled(opslet_log_level_t level);

/* Level parsing (case-insensitive, surrounding spaces ignored):
 * off/none, error, warn/warning, info, debug. */
bool opslet_log_parse_level(const char *str, opslet_log_level_t *out_level);
const char *opslet_log_level_name(opslet_log_level_t level);

/* "YYYY-MM-DDTHH:MM:SS.mmmZ" from Unix epoch milliseconds, pure integer
 * Gregorian conversion (no gmtime/locale/TZ dependency). Needs out_cap >= 25;
 * the year is clamped to 1970..9999. */
void opslet_log_format_utc_ms(uint64_t wall_ms, char *out, size_t out_cap);

/* Replace ASCII control bytes (< 0x20 and 0x7F) with spaces in place.
 * Bytes >= 0x80 (UTF-8 sequences) are preserved. */
void opslet_log_sanitize_inplace(char *buf, size_t len);

/* Copy url into out while masking the userinfo part of scheme://userinfo@host
 * (credentials are replaced by same-length '*'). Output stays NUL-terminated. */
void opslet_log_redact_url(const char *url, char *out, size_t out_cap);

/* Single-line writer: "<UTC> <LEVEL> [<module>] <message>\n" on stderr. */
void opslet_log_write(opslet_log_level_t level,
                      const char *module,
                      const char *fmt, ...) OPSLET_LOG_PRINTF_ATTR(3, 4);

/* Compile-time pruning: levels above OPSLET_LOG_MAX_LEVEL keep a dead branch so
 * that format strings and argument variables are still type-checked (no new
 * -Wall / -Wformat warnings) while producing no code at all. */
#if OPSLET_LOG_MAX_LEVEL >= 1
#define OPSLET_LOGE(mod, ...) \
    do { if (opslet_log_enabled(OPSLET_LOG_ERROR)) { opslet_log_write(OPSLET_LOG_ERROR, (mod), __VA_ARGS__); } } while (0)
#else
#define OPSLET_LOGE(mod, ...) \
    do { if (0) { opslet_log_write(OPSLET_LOG_ERROR, (mod), __VA_ARGS__); } } while (0)
#endif

#if OPSLET_LOG_MAX_LEVEL >= 2
#define OPSLET_LOGW(mod, ...) \
    do { if (opslet_log_enabled(OPSLET_LOG_WARN)) { opslet_log_write(OPSLET_LOG_WARN, (mod), __VA_ARGS__); } } while (0)
#else
#define OPSLET_LOGW(mod, ...) \
    do { if (0) { opslet_log_write(OPSLET_LOG_WARN, (mod), __VA_ARGS__); } } while (0)
#endif

#if OPSLET_LOG_MAX_LEVEL >= 3
#define OPSLET_LOGI(mod, ...) \
    do { if (opslet_log_enabled(OPSLET_LOG_INFO)) { opslet_log_write(OPSLET_LOG_INFO, (mod), __VA_ARGS__); } } while (0)
#else
#define OPSLET_LOGI(mod, ...) \
    do { if (0) { opslet_log_write(OPSLET_LOG_INFO, (mod), __VA_ARGS__); } } while (0)
#endif

#if OPSLET_LOG_MAX_LEVEL >= 4
#define OPSLET_LOGD(mod, ...) \
    do { if (opslet_log_enabled(OPSLET_LOG_DEBUG)) { opslet_log_write(OPSLET_LOG_DEBUG, (mod), __VA_ARGS__); } } while (0)
#else
#define OPSLET_LOGD(mod, ...) \
    do { if (0) { opslet_log_write(OPSLET_LOG_DEBUG, (mod), __VA_ARGS__); } } while (0)
#endif

#ifdef __cplusplus
}
#endif

#endif /* OPSLET_LOG_H */
