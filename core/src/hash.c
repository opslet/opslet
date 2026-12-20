/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/hash.h"

#include <ctype.h>
#include <stdint.h>

void opslet_sha256_init(opslet_sha256_t *ctx) {
    if (ctx == NULL) {
        return;
    }
    mg_sha256_init(&ctx->inner);
}

void opslet_sha256_update(opslet_sha256_t *ctx, const void *data, size_t len) {
    if (ctx == NULL || data == NULL || len == 0) {
        return;
    }
    mg_sha256_update(&ctx->inner, (const unsigned char *) data, len);
}

void opslet_sha256_final_hex(opslet_sha256_t *ctx, char out_hex[65]) {
    static const char hex_lut[] = "0123456789abcdef";
    unsigned char digest[32];
    size_t i;

    if (out_hex == NULL) {
        return;
    }
    if (ctx == NULL) {
        out_hex[0] = '\0';
        return;
    }

    mg_sha256_final(digest, &ctx->inner);
    for (i = 0; i < sizeof(digest); i++) {
        out_hex[i * 2] = hex_lut[(digest[i] >> 4) & 0x0F];
        out_hex[i * 2 + 1] = hex_lut[digest[i] & 0x0F];
    }
    out_hex[64] = '\0';
}

bool opslet_sha256_valid_hex(const char *s) {
    size_t i;
    if (s == NULL) {
        return false;
    }
    for (i = 0u; i < 64u; i++) {
        if (!isxdigit((unsigned char) s[i])) {
            return false;
        }
    }
    return s[64] == '\0';
}

bool opslet_sha256_equal_hex(const char *a, const char *b) {
    size_t i;
    if (a == NULL || b == NULL) {
        return false;
    }
    for (i = 0u; i < 64u; i++) {
        unsigned char ca = (unsigned char) a[i];
        unsigned char cb = (unsigned char) b[i];
        if (!isxdigit(ca) || !isxdigit(cb)) {
            return false;
        }
        if (tolower(ca) != tolower(cb)) {
            return false;
        }
    }
    return a[64] == '\0' && b[64] == '\0';
}

int opslet_sha256_file(FILE *fp, uint64_t *out_bytes, char out_hex[65]) {
    opslet_sha256_t ctx;
    uint8_t buf[8192];
    uint64_t total = 0u;
    size_t n;

    if (fp == NULL || out_hex == NULL) {
        return -1;
    }
    opslet_sha256_init(&ctx);
    while ((n = fread(buf, 1, sizeof(buf), fp)) > 0u) {
        opslet_sha256_update(&ctx, buf, n);
        total += (uint64_t) n;
    }
    if (ferror(fp)) {
        return -1;
    }
    opslet_sha256_final_hex(&ctx, out_hex);
    if (out_bytes != NULL) {
        *out_bytes = total;
    }
    return 0;
}
