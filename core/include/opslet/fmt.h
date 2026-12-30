/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_FMT_H
#define OPSLET_FMT_H

#include "opslet/util.h"

#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Lightweight printf/snprintf wrappers backed by Mongoose's mg_vxprintf.
 * Avoids linking a duplicate libc/libmingwex printf + float formatting engine
 * into static binaries while preserving C99 return-value and NUL-termination
 * semantics for the integer/string specifiers used across opslet.
 *
 * Supported subset (mg_vxprintf): %%, %c, %s, %.*s, %.Ns, %d, %u, %x, %ld,
 * %lu, %lx, %lld, %llu, %llx (with width / '0' / '-' / '#' flags).
 * Do NOT use: %zu/%zd/%zx, %o, %i, %+d, % d, dynamic '*' width, integer
 * precision (%.2d), %X (emits lowercase), %p (32-bit long on Win64 LLP64),
 * %0Nd on negative integers, or %m/%M (Mongoose custom printers). */
int opslet_vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap) OPSLET_PRINTF_ATTR(3, 0);
int opslet_snprintf(char *buf, size_t cap, const char *fmt, ...) OPSLET_PRINTF_ATTR(3, 4);

int opslet_vfprintf(FILE *fp, const char *fmt, va_list ap) OPSLET_PRINTF_ATTR(2, 0);
int opslet_fprintf(FILE *fp, const char *fmt, ...) OPSLET_PRINTF_ATTR(2, 3);
int opslet_printf(const char *fmt, ...) OPSLET_PRINTF_ATTR(1, 2);

#ifdef __cplusplus
}
#endif

#endif /* OPSLET_FMT_H */
