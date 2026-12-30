/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/fmt.h"

#include "opslet/mg.h"

#include <limits.h>
#include <stdbool.h>

int opslet_vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap) {
    va_list copy;
    size_t n;

    if (fmt == NULL || (buf == NULL && cap > 0u)) {
        return -1;
    }

    va_copy(copy, ap);
    n = mg_vsnprintf(buf, cap, fmt, &copy);
    va_end(copy);

    if (n > (size_t) INT_MAX) {
        return -1;
    }
    return (int) n;
}

int opslet_snprintf(char *buf, size_t cap, const char *fmt, ...) {
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = opslet_vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return n;
}

typedef struct {
    FILE  *fp;
    char   buf[256];
    size_t len;
    bool   err;
} fmt_file_ctx_t;

static void fmt_file_flush(fmt_file_ctx_t *ctx) {
    if (ctx->len == 0u) {
        return;
    }
    if (!ctx->err && fwrite(ctx->buf, 1u, ctx->len, ctx->fp) != ctx->len) {
        ctx->err = true;
    }
    ctx->len = 0u;
}

static void fmt_file_out(char ch, void *param) {
    fmt_file_ctx_t *ctx = (fmt_file_ctx_t *) param;
    if (ctx->err) {
        return;
    }
    ctx->buf[ctx->len++] = ch;
    if (ctx->len == sizeof(ctx->buf)) {
        fmt_file_flush(ctx);
    }
}

int opslet_vfprintf(FILE *fp, const char *fmt, va_list ap) {
    fmt_file_ctx_t ctx;
    va_list copy;
    size_t n;

    if (fp == NULL || fmt == NULL) {
        return -1;
    }
    ctx.fp = fp;
    ctx.len = 0u;
    ctx.err = false;

    va_copy(copy, ap);
    n = mg_vxprintf(fmt_file_out, &ctx, fmt, &copy);
    va_end(copy);

    fmt_file_flush(&ctx);
    if (ctx.err || n > (size_t) INT_MAX) {
        return -1;
    }
    return (int) n;
}

int opslet_fprintf(FILE *fp, const char *fmt, ...) {
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = opslet_vfprintf(fp, fmt, ap);
    va_end(ap);
    return n;
}

int opslet_printf(const char *fmt, ...) {
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = opslet_vfprintf(stdout, fmt, ap);
    va_end(ap);
    return n;
}
