/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_HASH_H
#define OPSLET_HASH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "opslet/mg.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Streaming SHA-256 context wrapping Mongoose's implementation. */
typedef struct {
    mg_sha256_ctx inner;
} opslet_sha256_t;

void opslet_sha256_init(opslet_sha256_t *ctx);
void opslet_sha256_update(opslet_sha256_t *ctx, const void *data, size_t len);
/* Finalize the digest and write 64 lowercase hex chars + NUL into out_hex. */
void opslet_sha256_final_hex(opslet_sha256_t *ctx, char out_hex[65]);
/* Return true iff s is an exact 64-char hex SHA-256 string. */
bool opslet_sha256_valid_hex(const char *s);
/* Case-insensitive equality check for two 64-char hex SHA-256 digests. */
bool opslet_sha256_equal_hex(const char *a, const char *b);
/* Stream the remainder of fp, outputting total bytes read and lowercase hex digest. */
int  opslet_sha256_file(FILE *fp, uint64_t *out_bytes, char out_hex[65]);

#ifdef __cplusplus
}
#endif

#endif /* OPSLET_HASH_H */
