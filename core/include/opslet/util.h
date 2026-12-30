/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_UTIL_H
#define OPSLET_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* opslet_snprintf/opslet_fprintf/opslet_log_write all route through Mongoose's
 * mg_vxprintf which speaks POSIX/GNU %llu/%.*s format specifiers on every
 * platform (never MSVCRT %I64u), so use gnu_printf on MinGW GCC. */
#if defined(__MINGW32__) && !defined(__clang__)
#define OPSLET_PRINTF_ATTR(fmt_idx, arg_idx) \
    __attribute__((format(gnu_printf, fmt_idx, arg_idx)))
#elif defined(__GNUC__) || defined(__clang__)
#define OPSLET_PRINTF_ATTR(fmt_idx, arg_idx) \
    __attribute__((format(printf, fmt_idx, arg_idx)))
#else
#define OPSLET_PRINTF_ATTR(fmt_idx, arg_idx)
#endif

/* Copy NUL-terminated src into dst[0..cap-1].
 * NULL src writes an empty string. Returns 0 on success, -1 on invalid args or truncation. */
int opslet_str_copy(char *dst, size_t cap, const char *src);

/* Returns true if s is non-NULL and contains CR ('\r') or LF ('\n'). */
bool opslet_str_has_crlf(const char *s);

/* Parse an unsigned base-10 integer from a non-empty C string (digits only, overflow-checked). */
bool opslet_parse_u32_cstr(const char *s, uint32_t *out);
bool opslet_parse_u64_cstr(const char *s, uint64_t *out);

/* Parse an unsigned base-10 integer from a slice, allowing leading/trailing ASCII space or tab. */
bool opslet_parse_u64_slice(const char *s, size_t len, uint64_t *out);

/* Build a sibling hidden temporary file path in the same directory as final_path:
 *   "<dir><sep>.<leaf>.<ns>.<tag>.tmp"
 * Handles POSIX '/', Windows '/' and '\\', and Windows drive-relative "C:name".
 * Returns 0 on success, -1 on invalid path/leaf (empty, ".", ".."), or -2 if out_cap is too small. */
int opslet_path_make_sibling_tmp(const char *final_path, const char *ns, const char *tag,
                                 char *out_tmp, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif /* OPSLET_UTIL_H */
