/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#if !defined(_WIN32_WINNT) || (_WIN32_WINNT < 0x0600)
#undef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif

#include "opslet/pal.h"

#include <windows.h>
#include <bcrypt.h>

int pal_random_bytes(void *buf, size_t len) {
    unsigned char *p = (unsigned char *) buf;
    size_t rem = len;

    if (len == 0) {
        return 0;
    }
    if (buf == NULL) {
        return -1;
    }
    while (rem > 0) {
        ULONG chunk = (rem > 0x7FFFFFFFUL) ? 0x7FFFFFFFUL : (ULONG) rem;
        if (BCryptGenRandom(NULL, (PUCHAR) p, chunk, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
            return -1;
        }
        p += (size_t) chunk;
        rem -= (size_t) chunk;
    }
    return 0;
}

#else /* POSIX */

#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#elif defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#else
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "opslet/pal.h"

#include <errno.h>
#include <fcntl.h>
#if defined(__linux__)
#include <sys/syscall.h>
#endif
#include <unistd.h>

/* Read CSPRNG bytes via Linux getrandom(2) with /dev/urandom fallback. */
int pal_random_bytes(void *buf, size_t len) {
    unsigned char *p = (unsigned char *) buf;
    size_t rem = len;
    int fd;

    if (len == 0) {
        return 0;
    }
    if (buf == NULL) {
        return -1;
    }

#if defined(__linux__) && defined(SYS_getrandom)
    while (rem > 0) {
        long n = syscall(SYS_getrandom, p, rem, 0U);
        if (n > 0) {
            p += (size_t) n;
            rem -= (size_t) n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && errno == ENOSYS) {
            break; /* Fallback to /dev/urandom */
        }
        return -1;
    }
    if (rem == 0) {
        return 0;
    }
#endif

#if defined(O_CLOEXEC)
    fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
#else
    fd = open("/dev/urandom", O_RDONLY);
#endif
    if (fd < 0) {
        return -1;
    }
    while (rem > 0) {
        ssize_t n = read(fd, p, rem);
        if (n > 0) {
            p += (size_t) n;
            rem -= (size_t) n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

#endif /* _WIN32 */

#if MG_ENABLE_CUSTOM_RANDOM
bool mg_random(void *buf, size_t len);
bool mg_random(void *buf, size_t len) {
    if (len == 0u) {
        return true;
    }
    if (buf == NULL) {
        return false;
    }
    return pal_random_bytes(buf, len) == 0;
}
#endif
