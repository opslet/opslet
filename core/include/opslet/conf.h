/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_CONF_H
#define OPSLET_CONF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Strict ASCII case-insensitive boolean parser.
 * Accepts "1", "true", "yes", "on" -> *out = true,
 * and "0", "false", "no", "off" -> *out = false.
 * Returns true on valid input, false otherwise. */
bool opslet_parse_bool_strict(const char *s, bool *out);

typedef int (*opslet_conf_json_cb)(const char *json_buf, size_t json_len,
                                   void *user_data, char *err_buf, size_t err_cap);
typedef int (*opslet_conf_kv_cb)(const char *key, const char *val,
                                 void *user_data, char *err_buf, size_t err_cap);

/* Load a configuration file (max 1 MiB, strips optional UTF-8 BOM).
 * If the first non-whitespace byte is '{', invokes json_cb; otherwise parses
 * key=value lines (# comments, paired '...' or "..." quotes) via kv_cb.
 * When out_mode is non-NULL and the file is opened, stores the opened fd's
 * permission bits (POSIX fstat mode & 07777; synthetic 0644 on Win32).
 * Wipes the file buffer before freeing. Populates err_buf on failure.
 * Returns 0 on success, -1 on failure. */
int opslet_conf_load_file_ex(const char *path,
                             opslet_conf_json_cb json_cb,
                             opslet_conf_kv_cb kv_cb,
                             void *user_data,
                             uint32_t *out_mode,
                             char *err_buf, size_t err_cap);

int opslet_conf_load_file(const char *path,
                          opslet_conf_json_cb json_cb,
                          opslet_conf_kv_cb kv_cb,
                          void *user_data,
                          char *err_buf, size_t err_cap);

/* Typed JSON object field extraction helpers for config files.
 * Set *found (if non-NULL) = true if key exists and is non-null, false if absent/null.
 * On syntax/type/overflow error, populate err_buf (if non-NULL) and return -1. */
int opslet_conf_json_str(const char *buf, size_t len, const char *key,
                         char *out, size_t out_cap, bool *found,
                         char *err_buf, size_t err_cap);
int opslet_conf_json_u32(const char *buf, size_t len, const char *key,
                         uint32_t *out, bool *found,
                         char *err_buf, size_t err_cap);
int opslet_conf_json_u64(const char *buf, size_t len, const char *key,
                         uint64_t *out, bool *found,
                         char *err_buf, size_t err_cap);
int opslet_conf_json_bool(const char *buf, size_t len, const char *key,
                          bool *out, bool *found,
                          char *err_buf, size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif /* OPSLET_CONF_H */
