/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/conf.h"

#include "opslet/fmt.h"
#include "opslet/pal.h"
#include "opslet/protocol.h"
#include "opslet/sec.h"
#include "opslet/util.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define OPSLET_CONF_MAX_FILE_SIZE (1024ULL * 1024ULL)

OPSLET_PRINTF_ATTR(3, 4)
static void conf_set_errf(char *err_buf, size_t err_cap, const char *fmt, ...) {
    va_list ap;
    if (err_buf == NULL || err_cap == 0u) {
        return;
    }
    va_start(ap, fmt);
    opslet_vsnprintf(err_buf, err_cap, fmt, ap);
    va_end(ap);
}

static bool ascii_ieq(const char *a, const char *b) {
    size_t i = 0u;
    if (a == NULL || b == NULL) {
        return false;
    }
    while (a[i] != '\0' && b[i] != '\0') {
        unsigned char ca = (unsigned char) a[i];
        unsigned char cb = (unsigned char) b[i];
        if (ca >= 'A' && ca <= 'Z') {
            ca = (unsigned char) (ca + ('a' - 'A'));
        }
        if (cb >= 'A' && cb <= 'Z') {
            cb = (unsigned char) (cb + ('a' - 'A'));
        }
        if (ca != cb) {
            return false;
        }
        i++;
    }
    return a[i] == '\0' && b[i] == '\0';
}

bool opslet_parse_bool_strict(const char *s, bool *out) {
    if (s == NULL || s[0] == '\0' || out == NULL) {
        return false;
    }
    if (strcmp(s, "1") == 0 || ascii_ieq(s, "true") ||
        ascii_ieq(s, "yes") || ascii_ieq(s, "on")) {
        *out = true;
        return true;
    }
    if (strcmp(s, "0") == 0 || ascii_ieq(s, "false") ||
        ascii_ieq(s, "no") || ascii_ieq(s, "off")) {
        *out = false;
        return true;
    }
    return false;
}

static char *trim_ws(char *s) {
    char *end;
    while (*s != '\0' && isspace((unsigned char) *s)) {
        s++;
    }
    if (*s == '\0') {
        return s;
    }
    end = s + strlen(s) - 1;
    while (end > s && isspace((unsigned char) *end)) {
        *end-- = '\0';
    }
    return s;
}

int opslet_conf_load_file_ex(const char *path,
                             opslet_conf_json_cb json_cb,
                             opslet_conf_kv_cb kv_cb,
                             void *user_data,
                             uint32_t *out_mode,
                             char *err_buf, size_t err_cap) {
    uint64_t fsz = 0u;
    FILE *fp;
    char *buf;
    char *content;
    size_t content_len;
    size_t nread = 0u;
    size_t buf_sz;
    size_t i = 0u;

    if (out_mode != NULL) {
        *out_mode = 0u;
    }
    if (err_buf != NULL && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (path == NULL || path[0] == '\0') {
        conf_set_errf(err_buf, err_cap, "config file path is empty");
        return -1;
    }

    fp = pal_file_open_read_reg(path, true, &fsz, out_mode);
    if (fp == NULL) {
        conf_set_errf(err_buf, err_cap, "cannot open config file '%s': %s",
                      path, strerror(errno));
        return -1;
    }
    if (fsz > OPSLET_CONF_MAX_FILE_SIZE) {
        fclose(fp);
        conf_set_errf(err_buf, err_cap, "invalid config file size '%s'", path);
        return -1;
    }

    buf_sz = (size_t) fsz + 1u;
    buf = (char *) malloc(buf_sz);
    if (buf == NULL) {
        fclose(fp);
        conf_set_errf(err_buf, err_cap, "out of memory");
        return -1;
    }
    if (fsz > 0u) {
        nread = fread(buf, 1, (size_t) fsz, fp);
        if (ferror(fp)) {
            fclose(fp);
            opslet_sec_wipe(buf, buf_sz);
            free(buf);
            conf_set_errf(err_buf, err_cap, "failed to read config file '%s'", path);
            return -1;
        }
    }
    fclose(fp);
    buf[nread] = '\0';

    /* Strip optional leading UTF-8 BOM (common on Windows editors). */
    content = buf;
    content_len = nread;
    if (content_len >= 3u &&
        (unsigned char) content[0] == 0xEFu &&
        (unsigned char) content[1] == 0xBBu &&
        (unsigned char) content[2] == 0xBFu) {
        content += 3u;
        content_len -= 3u;
    }

    if (content_len > 0u && memchr(content, '\0', content_len) != NULL) {
        opslet_sec_wipe(buf, buf_sz);
        free(buf);
        conf_set_errf(err_buf, err_cap, "config file contains embedded NUL byte");
        return -1;
    }

    while (i < content_len && isspace((unsigned char) content[i])) {
        i++;
    }
    if (i < content_len && content[i] == '{') {
        int rc = -1;
        if (json_cb != NULL) {
            rc = json_cb(content + i, content_len - i, user_data, err_buf, err_cap);
        } else {
            conf_set_errf(err_buf, err_cap, "JSON config format is not supported");
        }
        opslet_sec_wipe(buf, buf_sz);
        free(buf);
        return rc;
    }

    if (kv_cb == NULL) {
        opslet_sec_wipe(buf, buf_sz);
        free(buf);
        conf_set_errf(err_buf, err_cap, "key=value config format is not supported");
        return -1;
    }

    {
        char *line = content;
        size_t line_no = 0u;
        while (line != NULL && *line != '\0') {
            char *nl = strchr(line, '\n');
            char *eq;
            char *k;
            char *v;
            size_t vlen;

            line_no++;
            if (nl != NULL) {
                *nl = '\0';
            }
            k = trim_ws(line);
            if (*k != '\0' && *k != '#') {
                eq = strchr(k, '=');
                if (eq == NULL) {
                    conf_set_errf(err_buf, err_cap, "invalid config syntax at line %lu",
                                  (unsigned long) line_no);
                    opslet_sec_wipe(buf, buf_sz);
                    free(buf);
                    return -1;
                }
                *eq = '\0';
                k = trim_ws(k);
                if (*k == '\0') {
                    conf_set_errf(err_buf, err_cap, "invalid config syntax at line %lu",
                                  (unsigned long) line_no);
                    opslet_sec_wipe(buf, buf_sz);
                    free(buf);
                    return -1;
                }
                v = trim_ws(eq + 1);
                vlen = strlen(v);
                if (vlen >= 2u && ((v[0] == '"' && v[vlen - 1u] == '"') ||
                                   (v[0] == '\'' && v[vlen - 1u] == '\''))) {
                    v[vlen - 1u] = '\0';
                    v++;
                }
                if (kv_cb(k, v, user_data, err_buf, err_cap) != 0) {
                    opslet_sec_wipe(buf, buf_sz);
                    free(buf);
                    return -1;
                }
            }
            line = (nl != NULL) ? (nl + 1) : NULL;
        }
    }

    opslet_sec_wipe(buf, buf_sz);
    free(buf);
    return 0;
}

int opslet_conf_load_file(const char *path,
                          opslet_conf_json_cb json_cb,
                          opslet_conf_kv_cb kv_cb,
                          void *user_data,
                          char *err_buf, size_t err_cap) {
    return opslet_conf_load_file_ex(path, json_cb, kv_cb, user_data, NULL, err_buf, err_cap);
}

static int json_check_rc(const char *key, int rc, bool *found,
                         char *err_buf, size_t err_cap) {
    if (rc == OPSLET_OK) {
        if (found != NULL) {
            *found = true;
        }
        return 0;
    }
    if (rc == OPSLET_E_NOT_FOUND) {
        if (found != NULL) {
            *found = false;
        }
        return 0;
    }
    if (rc == OPSLET_E_JSON) {
        conf_set_errf(err_buf, err_cap, "invalid JSON syntax in config file");
    } else if (rc == OPSLET_E_OVERFLOW) {
        conf_set_errf(err_buf, err_cap, "value for '%s' is too long", key);
    } else {
        conf_set_errf(err_buf, err_cap, "invalid JSON config field '%s'", key);
    }
    return -1;
}

int opslet_conf_json_str(const char *buf, size_t len, const char *key,
                         char *out, size_t out_cap, bool *found,
                         char *err_buf, size_t err_cap) {
    return json_check_rc(key, opslet_json_get_str(buf, len, key, out, out_cap),
                         found, err_buf, err_cap);
}

int opslet_conf_json_u32(const char *buf, size_t len, const char *key,
                         uint32_t *out, bool *found,
                         char *err_buf, size_t err_cap) {
    return json_check_rc(key, opslet_json_get_u32(buf, len, key, out),
                         found, err_buf, err_cap);
}

int opslet_conf_json_u64(const char *buf, size_t len, const char *key,
                         uint64_t *out, bool *found,
                         char *err_buf, size_t err_cap) {
    return json_check_rc(key, opslet_json_get_u64(buf, len, key, out),
                         found, err_buf, err_cap);
}

int opslet_conf_json_bool(const char *buf, size_t len, const char *key,
                          bool *out, bool *found,
                          char *err_buf, size_t err_cap) {
    return json_check_rc(key, opslet_json_get_bool(buf, len, key, out),
                         found, err_buf, err_cap);
}
