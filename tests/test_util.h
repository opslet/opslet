/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_TEST_UTIL_H
#define OPSLET_TEST_UTIL_H

#include "opslet/fmt.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_failures++; \
    } \
} while (0)

#define CHECK_MSG(cond, msg) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_failures++; \
    } \
} while (0)

#define CHECK_INT_EQ(a, b) do { \
    long long _opslet_a = (long long) (a); \
    long long _opslet_b = (long long) (b); \
    g_checks++; \
    if (_opslet_a != _opslet_b) { \
        opslet_fprintf(stderr, "FAIL %s:%d: %s (%lld) != %s (%lld)\n", \
                       __FILE__, __LINE__, #a, _opslet_a, #b, _opslet_b); \
        g_failures++; \
    } \
} while (0)

#define CHECK_U64_EQ(a, b) do { \
    uint64_t _opslet_a = (uint64_t) (a); \
    uint64_t _opslet_b = (uint64_t) (b); \
    g_checks++; \
    if (_opslet_a != _opslet_b) { \
        opslet_fprintf(stderr, "FAIL %s:%d: %s (%llu) != %s (%llu)\n", \
                       __FILE__, __LINE__, #a, (unsigned long long) _opslet_a, \
                       #b, (unsigned long long) _opslet_b); \
        g_failures++; \
    } \
} while (0)

#define CHECK_STR_EQ(actual, expected) do { \
    const char *_opslet_act = (actual); \
    const char *_opslet_exp = (expected); \
    g_checks++; \
    if (_opslet_act == NULL || _opslet_exp == NULL || strcmp(_opslet_act, _opslet_exp) != 0) { \
        fprintf(stderr, "FAIL %s:%d: %s (\"%s\") != %s (\"%s\")\n", \
                __FILE__, __LINE__, #actual, _opslet_act ? _opslet_act : "(null)", \
                #expected, _opslet_exp ? _opslet_exp : "(null)"); \
        g_failures++; \
    } \
} while (0)

#define OPSLET_TEST_SUMMARY() do { \
    if (g_failures != 0) { \
        fprintf(stderr, "FAILED: %d/%d checks failed\n", g_failures, g_checks); \
        return 1; \
    } \
    printf("PASS: %d checks\n", g_checks); \
    return 0; \
} while (0)

#endif /* OPSLET_TEST_UTIL_H */
