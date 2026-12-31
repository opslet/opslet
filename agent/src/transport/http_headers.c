/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "dispatcher.h"

#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>

static bool parse_strict_http_u64(const char *s, size_t len, uint64_t *out) {
    size_t i = 0u;
    uint64_t val = 0u;
    if (s == NULL || len == 0u) {
        return false;
    }
    while (i < len && (s[i] == ' ' || s[i] == '\t')) {
        i++;
    }
    if (i >= len || !isdigit((unsigned char) s[i])) {
        return false;
    }
    while (i < len && isdigit((unsigned char) s[i])) {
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

int dispatcher_validate_http_headers(const struct mg_http_message *hm,
                                     bool *out_has_cl, uint64_t *out_cl,
                                     bool *out_has_te, bool *out_is_chunked) {
    size_t i;
    size_t cl_count = 0u;
    size_t te_count = 0u;
    struct mg_str cl_val = {NULL, 0u};
    struct mg_str te_val = {NULL, 0u};
    uint64_t parsed_cl = 0u;

    if (out_has_cl != NULL) *out_has_cl = false;
    if (out_cl != NULL) *out_cl = 0u;
    if (out_has_te != NULL) *out_has_te = false;
    if (out_is_chunked != NULL) *out_is_chunked = false;

    if (hm == NULL) {
        return 400;
    }

    for (i = 0u; i < MG_MAX_HTTP_HEADERS; i++) {
        if (hm->headers[i].name.len == 0u) {
            break;
        }
        if (mg_strcasecmp(hm->headers[i].name, mg_str("Content-Length")) == 0) {
            cl_count++;
            cl_val = hm->headers[i].value;
        } else if (mg_strcasecmp(hm->headers[i].name, mg_str("Transfer-Encoding")) == 0) {
            te_count++;
            te_val = hm->headers[i].value;
        }
    }

    if (i == MG_MAX_HTTP_HEADERS) {
        return 431;
    }
    if (cl_count > 1u || te_count > 1u || (cl_count > 0u && te_count > 0u)) {
        return 400;
    }
    if (te_count == 1u) {
        bool is_response = (hm->method.buf != NULL && hm->method.len >= 5u &&
                            mg_strcasecmp(mg_str_n(hm->method.buf, 5u), mg_str("HTTP/")) == 0);
        struct mg_str http_ver = is_response ? hm->method : hm->proto;
        if (mg_strcasecmp(http_ver, mg_str("HTTP/1.1")) != 0) {
            return 400;
        }
        if (mg_strcasecmp(te_val, mg_str("chunked")) != 0) {
            return 400;
        }
        if (out_has_te != NULL) *out_has_te = true;
        if (out_is_chunked != NULL) *out_is_chunked = true;
    } else if (cl_count == 1u) {
        if (!parse_strict_http_u64(cl_val.buf, cl_val.len, &parsed_cl)) {
            return 400;
        }
        if (out_has_cl != NULL) *out_has_cl = true;
        if (out_cl != NULL) *out_cl = parsed_cl;
    }
    return 0;
}
