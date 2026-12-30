/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/util.h"

#include "opslet/fmt.h"

#include <ctype.h>
#include <string.h>

int opslet_str_copy(char *dst, size_t cap, const char *src) {
    size_t len;
    if (dst == NULL || cap == 0u) {
        return -1;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return 0;
    }
    len = strlen(src);
    if (len >= cap) {
        return -1;
    }
    memcpy(dst, src, len + 1u);
    return 0;
}

bool opslet_str_has_crlf(const char *s) {
    return s != NULL && (strchr(s, '\r') != NULL || strchr(s, '\n') != NULL);
}

bool opslet_parse_u64_cstr(const char *s, uint64_t *out) {
    size_t i;
    uint64_t val = 0u;
    if (s == NULL || s[0] == '\0' || out == NULL) {
        return false;
    }
    for (i = 0u; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char) s[i];
        uint64_t d;
        if (c < '0' || c > '9') {
            return false;
        }
        d = (uint64_t) (c - '0');
        if (val > (UINT64_MAX - d) / 10ULL) {
            return false;
        }
        val = val * 10ULL + d;
    }
    *out = val;
    return true;
}

bool opslet_parse_u32_cstr(const char *s, uint32_t *out) {
    uint64_t v = 0u;
    if (out == NULL || !opslet_parse_u64_cstr(s, &v) || v > UINT32_MAX) {
        return false;
    }
    *out = (uint32_t) v;
    return true;
}

bool opslet_parse_u64_slice(const char *s, size_t len, uint64_t *out) {
    size_t i = 0u;
    uint64_t val = 0u;
    if (s == NULL || len == 0u || out == NULL) {
        return false;
    }
    while (i < len && (s[i] == ' ' || s[i] == '\t')) {
        i++;
    }
    if (i >= len || s[i] < '0' || s[i] > '9') {
        return false;
    }
    while (i < len && s[i] >= '0' && s[i] <= '9') {
        uint64_t d = (uint64_t) (s[i] - '0');
        if (val > (UINT64_MAX - d) / 10ULL) {
            return false;
        }
        val = val * 10ULL + d;
        i++;
    }
    while (i < len && (s[i] == ' ' || s[i] == '\t')) {
        i++;
    }
    if (i != len) {
        return false;
    }
    *out = val;
    return true;
}

int opslet_path_make_sibling_tmp(const char *final_path, const char *ns, const char *tag,
                                 char *out_tmp, size_t out_cap) {
    const char *slash;
    const char *leaf;
    int n;
#ifdef _WIN32
    bool win_drive_rel = false;
#endif

    if (out_tmp != NULL && out_cap > 0u) {
        out_tmp[0] = '\0';
    }
    if (final_path == NULL || final_path[0] == '\0' ||
        ns == NULL || ns[0] == '\0' ||
        tag == NULL || tag[0] == '\0' ||
        out_tmp == NULL || out_cap == 0u) {
        return -1;
    }

    slash = strrchr(final_path, '/');
#ifdef _WIN32
    {
        const char *bslash = strrchr(final_path, '\\');
        if (bslash != NULL && (slash == NULL || bslash > slash)) {
            slash = bslash;
        }
        if (slash == NULL && isalpha((unsigned char) final_path[0]) && final_path[1] == ':') {
            win_drive_rel = true;
        }
    }
#endif

    if (slash != NULL) {
        leaf = slash + 1;
    } else {
#ifdef _WIN32
        leaf = win_drive_rel ? (final_path + 2) : final_path;
#else
        leaf = final_path;
#endif
    }
    if (leaf[0] == '\0' || strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0) {
        return -1;
    }

    if (slash == NULL) {
#ifdef _WIN32
        if (win_drive_rel) {
            n = opslet_snprintf(out_tmp, out_cap, "%c:.%s.%s.%s.tmp",
                         final_path[0], leaf, ns, tag);
        } else
#endif
        {
            n = opslet_snprintf(out_tmp, out_cap, ".%s.%s.%s.tmp", leaf, ns, tag);
        }
    } else if (slash == final_path) {
        n = opslet_snprintf(out_tmp, out_cap, "%c.%s.%s.%s.tmp", *slash, leaf, ns, tag);
    } else {
        int dir_len = (int) (slash - final_path);
        n = opslet_snprintf(out_tmp, out_cap, "%.*s%c.%s.%s.%s.tmp",
                     dir_len, final_path, *slash, leaf, ns, tag);
    }

    if (n < 0 || (size_t) n >= out_cap) {
        out_tmp[0] = '\0';
        return -2;
    }
    return 0;
}
