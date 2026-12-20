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
#include "opslet/sec.h"
#include "opslet/utf8_win.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <io.h>
#include <limits.h>
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <windows.h>
#include <bcrypt.h>

#ifndef IO_REPARSE_TAG_MOUNT_POINT
#define IO_REPARSE_TAG_MOUNT_POINT (0xA0000003L)
#endif
#ifndef IO_REPARSE_TAG_SYMLINK
#define IO_REPARSE_TAG_SYMLINK (0xA000000CL)
#endif

struct pal_mutex {
    CRITICAL_SECTION cs;
};

struct pal_cond {
    CONDITION_VARIABLE cv;
};

struct pal_thread {
    HANDLE handle;
    pal_thread_fn fn;
    void *arg;
};

struct pal_proc {
    HANDLE process;
    HANDLE job;
    HANDLE stdin_wr;
    HANDLE stdout_rd;
    HANDLE stderr_rd;
    int exited;
    int stdin_closing;
    int exit_code;
    UINT fallback_cp;
    bool out_eof[2];
    opslet_win_out_norm_t out_norm[2]; /* [0] = stdout (stream=1), [1] = stderr (stream=2) */
    CRITICAL_SECTION state_lock; /* Leaf lock: protects process/job/stdin_wr/stdin_closing/exited/exit_code/stdout_rd/stderr_rd */
    CRITICAL_SECTION stdin_lock; /* Outer/leaf lock (stdin_lock -> state_lock): serializes stdin writes and close */
    CRITICAL_SECTION wait_lock;  /* Outer lock (wait_lock -> state_lock): serializes pal_proc_wait */
};

static void pal_copy_str(char *dst, size_t dst_size, const char *src) {
    size_t len;
    if (dst == NULL || dst_size == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    len = strlen(src);
    if (len >= dst_size) {
        len = dst_size - 1;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static wchar_t *pal_utf8_to_wide(const char *utf8) {
    int needed;
    wchar_t *wide;
    if (utf8 == NULL) {
        return NULL;
    }
    needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, NULL, 0);
    if (needed <= 0) {
        return NULL;
    }
    wide = (wchar_t *) calloc((size_t) needed, sizeof(wchar_t));
    if (wide == NULL) {
        return NULL;
    }
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, wide, needed) <= 0) {
        free(wide);
        return NULL;
    }
    return wide;
}

static int pal_wide_to_utf8(const wchar_t *wide, char *out, size_t out_cap) {
    int needed;
    if (wide == NULL || out == NULL || out_cap == 0u) {
        errno = EINVAL;
        return -1;
    }
    needed = WideCharToMultiByte(CP_UTF8, 0, wide, -1, NULL, 0, NULL, NULL);
    if (needed <= 0) {
        errno = EIO;
        return -1;
    }
    if ((size_t) needed > out_cap) {
        errno = ENAMETOOLONG;
        return -1;
    }
    if (WideCharToMultiByte(CP_UTF8, 0, wide, -1, out, needed, NULL, NULL) <= 0) {
        errno = EIO;
        return -1;
    }
    return 0;
}

static int pal_map_win_err(DWORD err) {
    switch (err) {
        case ERROR_FILE_NOT_FOUND:
        case ERROR_PATH_NOT_FOUND:
        case ERROR_INVALID_DRIVE:
        case ERROR_BAD_NETPATH:
        case ERROR_BAD_NET_NAME:
            return ENOENT;
        case ERROR_ACCESS_DENIED:
        case ERROR_SHARING_VIOLATION:
        case ERROR_LOCK_VIOLATION:
        case ERROR_PRIVILEGE_NOT_HELD:
            return EACCES;
        case ERROR_WRITE_PROTECT:
            return EROFS;
        case ERROR_ALREADY_EXISTS:
        case ERROR_FILE_EXISTS:
            return EEXIST;
        case ERROR_FILENAME_EXCED_RANGE:
        case ERROR_BUFFER_OVERFLOW:
            return ENAMETOOLONG;
        case ERROR_CANT_RESOLVE_FILENAME:
            return ELOOP;
        case ERROR_DIRECTORY:
            return ENOTDIR;
        case ERROR_INVALID_PARAMETER:
        case ERROR_INVALID_NAME:
            return EINVAL;
        case ERROR_NOT_SAME_DEVICE:
            return EXDEV;
        case ERROR_NOT_ENOUGH_MEMORY:
        case ERROR_OUTOFMEMORY:
            return ENOMEM;
        default:
            return EIO;
    }
}

/* Inspect an already-open handle's reparse tag via FileAttributeTagInfo (Vista+).
 * Fails closed (returns true) if the tag cannot be queried. */
static bool pal_win_handle_is_link_reparse(HANDLE h) {
    FILE_ATTRIBUTE_TAG_INFO fati;

    if (h == NULL || h == INVALID_HANDLE_VALUE) {
        return true;
    }
    memset(&fati, 0, sizeof(fati));
    if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &fati, sizeof(fati))) {
        return true;
    }
    if ((fati.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
        return false;
    }
    return fati.ReparseTag == IO_REPARSE_TAG_SYMLINK ||
           fati.ReparseTag == IO_REPARSE_TAG_MOUNT_POINT;
}

/* Distinguish true link reparse points (symlink / junction) from benign cloud
 * placeholder / compression reparse points (e.g. OneDrive, WOF) without
 * requiring parent directory listing or failing on trailing slashes / roots. */
static bool pal_win_is_link_reparse(const wchar_t *wpath) {
    HANDLE h;
    bool is_link;

    if (wpath == NULL || wpath[0] == L'\0') {
        return true;
    }
    h = CreateFileW(wpath, FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    NULL);
    if (h == INVALID_HANDLE_VALUE) {
        return true;
    }
    is_link = pal_win_handle_is_link_reparse(h);
    CloseHandle(h);
    return is_link;
}

static bool pal_win_is_device_path(const wchar_t *wpath) {
    if (wpath == NULL) {
        return false;
    }
    if ((wpath[0] == L'\\' || wpath[0] == L'/') &&
        (wpath[1] == L'\\' || wpath[1] == L'/') &&
        (wpath[2] == L'.'  || wpath[2] == L'?') &&
        (wpath[3] == L'\\' || wpath[3] == L'/')) {
        return true;
    }
    return false;
}

int pal_get_sysinfo(pal_sysinfo_t *out) {
    wchar_t whost[256];
    DWORD host_len = (DWORD) (sizeof(whost) / sizeof(whost[0]));
    char host_utf8[1024];

    if (out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    memset(whost, 0, sizeof(whost));
    if (GetComputerNameExW(ComputerNameDnsHostname, whost, &host_len) &&
        host_len > 0 &&
        pal_wide_to_utf8(whost, host_utf8, sizeof(host_utf8)) == 0 &&
        host_utf8[0] != '\0') {
        pal_copy_str(out->hostname, sizeof(out->hostname), host_utf8);
    } else {
        pal_copy_str(out->hostname, sizeof(out->hostname), "unknown");
    }
    pal_copy_str(out->os, sizeof(out->os), "windows");
#if defined(_M_AMD64) || defined(__x86_64__)
    pal_copy_str(out->arch, sizeof(out->arch), "amd64");
#elif defined(_M_ARM64) || defined(__aarch64__)
    pal_copy_str(out->arch, sizeof(out->arch), "arm64");
#elif defined(_M_IX86) || defined(__i386__)
    pal_copy_str(out->arch, sizeof(out->arch), "386");
#else
    pal_copy_str(out->arch, sizeof(out->arch), "unknown");
#endif
    return 0;
}

uint64_t pal_time_ms(void) {
    return (uint64_t) GetTickCount64();
}

uint64_t pal_wall_time_ms(void) {
    FILETIME ft;
    ULARGE_INTEGER ui;
    const uint64_t EPOCH_DIFF_100NS = 116444736000000000ULL;

    GetSystemTimeAsFileTime(&ft);
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    if (ui.QuadPart < EPOCH_DIFF_100NS) {
        return 0;
    }
    return (ui.QuadPart - EPOCH_DIFF_100NS) / 10000ULL;
}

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

unsigned long pal_getpid(void) {
    return (unsigned long) GetCurrentProcessId();
}

int pal_getcwd(char *buf, size_t cap) {
    DWORD needed;
    wchar_t *wbuf = NULL;
    DWORD got = 0;
    int attempt;
    int rc;

    if (buf == NULL || cap == 0u) {
        errno = EINVAL;
        return -1;
    }
    needed = GetCurrentDirectoryW(0, NULL);
    for (attempt = 0; attempt < 2; attempt++) {
        if (needed == 0) {
            errno = pal_map_win_err(GetLastError());
            buf[0] = '\0';
            return -1;
        }
        wbuf = (wchar_t *) calloc((size_t) needed + 1u, sizeof(wchar_t));
        if (wbuf == NULL) {
            errno = ENOMEM;
            buf[0] = '\0';
            return -1;
        }
        got = GetCurrentDirectoryW(needed + 1u, wbuf);
        if (got == 0) {
            DWORD err = GetLastError();
            free(wbuf);
            errno = pal_map_win_err(err);
            buf[0] = '\0';
            return -1;
        }
        if (got <= needed) {
            break;
        }
        /* CWD grew concurrently; retry once with the new required size */
        free(wbuf);
        wbuf = NULL;
        needed = got;
    }
    if (wbuf == NULL || got == 0 || got > needed) {
        free(wbuf);
        errno = ERANGE;
        buf[0] = '\0';
        return -1;
    }
    rc = pal_wide_to_utf8(wbuf, buf, cap);
    free(wbuf);
    if (rc != 0) {
        buf[0] = '\0';
    }
    return rc;
}

int pal_temp_dir(char *buf, size_t cap) {
    DWORD needed;
    wchar_t *wbuf;
    size_t wlen;
    int rc;

    if (buf == NULL || cap == 0u) {
        errno = EINVAL;
        return -1;
    }
    needed = GetTempPathW(0, NULL);
    if (needed == 0) {
        errno = pal_map_win_err(GetLastError());
        buf[0] = '\0';
        return -1;
    }
    wbuf = (wchar_t *) calloc((size_t) needed + 1u, sizeof(wchar_t));
    if (wbuf == NULL) {
        errno = ENOMEM;
        buf[0] = '\0';
        return -1;
    }
    wlen = (size_t) GetTempPathW(needed + 1u, wbuf);
    if (wlen == 0u || wlen > (size_t) needed) {
        errno = pal_map_win_err(GetLastError());
        free(wbuf);
        buf[0] = '\0';
        return -1;
    }
    while (wlen > 1u && (wbuf[wlen - 1u] == L'\\' || wbuf[wlen - 1u] == L'/')) {
        if (wlen == 3u && wbuf[1] == L':') {
            break;
        }
        wbuf[--wlen] = L'\0';
    }
    rc = pal_wide_to_utf8(wbuf, buf, cap);
    free(wbuf);
    if (rc != 0) {
        buf[0] = '\0';
    }
    return rc;
}

int pal_args_utf8_init(int in_argc, char **in_argv, int *out_argc, char ***out_argv) {
    const wchar_t *wcmd;
    (void) in_argc;
    (void) in_argv;

    if (out_argc == NULL || out_argv == NULL) {
        return -1;
    }
    wcmd = GetCommandLineW();
    return opslet_win_parse_cmdline_u16((const uint16_t *) wcmd, out_argc, out_argv);
}

void pal_args_utf8_free(int argc, char **argv) {
    opslet_win_free_utf8_argv(argc, argv);
}

int pal_getenv_utf8(const char *name, char *out_buf, size_t out_cap) {
    wchar_t *wname;
    wchar_t *wval = NULL;
    DWORD needed;
    DWORD got = 0;
    int attempt;
    int u8_needed;
    int written;

    if (name == NULL || name[0] == '\0' || out_buf == NULL || out_cap == 0u) {
        return -1;
    }
    out_buf[0] = '\0';

    wname = pal_utf8_to_wide(name);
    if (wname == NULL) {
        return -1;
    }

    needed = GetEnvironmentVariableW(wname, NULL, 0);
    if (needed == 0u) {
        DWORD err = GetLastError();
        free(wname);
        return (err == ERROR_ENVVAR_NOT_FOUND || err == ERROR_SUCCESS) ? 0 : -1;
    }

    for (attempt = 0; attempt < 2; attempt++) {
        wval = (wchar_t *) calloc((size_t) needed + 1u, sizeof(wchar_t));
        if (wval == NULL) {
            free(wname);
            return -1;
        }
        got = GetEnvironmentVariableW(wname, wval, needed + 1u);
        if (got == 0u) {
            opslet_sec_wipe(wval, ((size_t) needed + 1u) * sizeof(wchar_t));
            free(wval);
            free(wname);
            return 0;
        }
        if (got <= needed) {
            break;
        }
        opslet_sec_wipe(wval, ((size_t) needed + 1u) * sizeof(wchar_t));
        free(wval);
        wval = NULL;
        needed = got;
    }
    free(wname);
    if (wval == NULL || got == 0u || got > needed) {
        if (wval != NULL) {
            opslet_sec_wipe(wval, ((size_t) needed + 1u) * sizeof(wchar_t));
            free(wval);
        }
        return -1;
    }

    u8_needed = WideCharToMultiByte(CP_UTF8, 0, wval, (int) got, NULL, 0, NULL, NULL);
    if (u8_needed <= 0) {
        opslet_sec_wipe(wval, ((size_t) needed + 1u) * sizeof(wchar_t));
        free(wval);
        return -1;
    }
    if ((size_t) u8_needed >= out_cap) {
        char *tmp = (char *) malloc((size_t) u8_needed + 1u);
        if (tmp != NULL) {
            int n = WideCharToMultiByte(CP_UTF8, 0, wval, (int) got, tmp, u8_needed, NULL, NULL);
            if (n > 0) {
                size_t copy = out_cap - 1u;
                while (copy > 0u && (((unsigned char) tmp[copy]) & 0xC0u) == 0x80u) {
                    copy--;
                }
                if (copy > 0u) {
                    memcpy(out_buf, tmp, copy);
                }
                out_buf[copy] = '\0';
            }
            opslet_sec_wipe(tmp, (size_t) u8_needed + 1u);
            free(tmp);
        }
        opslet_sec_wipe(wval, ((size_t) needed + 1u) * sizeof(wchar_t));
        free(wval);
        return -2;
    }

    written = WideCharToMultiByte(CP_UTF8, 0, wval, (int) got, out_buf, (int) (out_cap - 1u),
                                  NULL, NULL);
    opslet_sec_wipe(wval, ((size_t) needed + 1u) * sizeof(wchar_t));
    free(wval);
    if (written <= 0 || (size_t) written >= out_cap) {
        out_buf[0] = '\0';
        return -1;
    }
    out_buf[written] = '\0';
    return 1;
}

int pal_mutex_init(pal_mutex_t **m) {
    pal_mutex_t *obj;
    if (m == NULL) {
        return -1;
    }
    *m = NULL;
    obj = (pal_mutex_t *) calloc(1, sizeof(*obj));
    if (obj == NULL) {
        return -1;
    }
    InitializeCriticalSection(&obj->cs);
    *m = obj;
    return 0;
}

void pal_mutex_lock(pal_mutex_t *m) {
    if (m != NULL) {
        EnterCriticalSection(&m->cs);
    }
}

void pal_mutex_unlock(pal_mutex_t *m) {
    if (m != NULL) {
        LeaveCriticalSection(&m->cs);
    }
}

void pal_mutex_destroy(pal_mutex_t *m) {
    if (m != NULL) {
        DeleteCriticalSection(&m->cs);
        free(m);
    }
}

int pal_cond_init(pal_cond_t **c) {
    pal_cond_t *obj;
    if (c == NULL) {
        return -1;
    }
    *c = NULL;
    obj = (pal_cond_t *) calloc(1, sizeof(*obj));
    if (obj == NULL) {
        return -1;
    }
    InitializeConditionVariable(&obj->cv);
    *c = obj;
    return 0;
}

void pal_cond_destroy(pal_cond_t *c) {
    free(c);
}

void pal_cond_wait(pal_cond_t *c, pal_mutex_t *m) {
    if (c != NULL && m != NULL) {
        (void) SleepConditionVariableCS(&c->cv, &m->cs, INFINITE);
    }
}

void pal_cond_signal(pal_cond_t *c) {
    if (c != NULL) {
        WakeConditionVariable(&c->cv);
    }
}

void pal_cond_broadcast(pal_cond_t *c) {
    if (c != NULL) {
        WakeAllConditionVariable(&c->cv);
    }
}

static unsigned __stdcall pal_win_thread_trampoline(void *arg) {
    pal_thread_t *t = (pal_thread_t *) arg;
    if (t != NULL && t->fn != NULL) {
        t->fn(t->arg);
    }
    return 0;
}

int pal_thread_create(pal_thread_t **t, pal_thread_fn fn, void *arg) {
    pal_thread_t *obj;
    uintptr_t h;
    if (t == NULL || fn == NULL) {
        return -1;
    }
    *t = NULL;
    obj = (pal_thread_t *) calloc(1, sizeof(*obj));
    if (obj == NULL) {
        return -1;
    }
    obj->fn = fn;
    obj->arg = arg;
    h = _beginthreadex(NULL, 0, pal_win_thread_trampoline, obj, 0, NULL);
    if (h == 0) {
        free(obj);
        return -1;
    }
    obj->handle = (HANDLE) h;
    *t = obj;
    return 0;
}

int pal_thread_join(pal_thread_t *t) {
    DWORD rc;
    if (t == NULL) {
        return -1;
    }
    rc = WaitForSingleObject(t->handle, INFINITE);
    CloseHandle(t->handle);
    free(t);
    return (rc == WAIT_OBJECT_0) ? 0 : -1;
}

static void pal_close_handle(HANDLE *h) {
    if (h != NULL && *h != NULL && *h != INVALID_HANDLE_VALUE) {
        CloseHandle(*h);
        *h = NULL;
    }
}

static int pal_win_env_cmp(const void *a, const void *b) {
    const wchar_t *sa = *(const wchar_t *const *) a;
    const wchar_t *sb = *(const wchar_t *const *) b;
    const wchar_t *eqa = wcschr(sa, L'=');
    const wchar_t *eqb = wcschr(sb, L'=');
    int lena;
    int lenb;
    int cmp;

    if (eqa == sa) {
        eqa = wcschr(sa + 1, L'=');
    }
    if (eqb == sb) {
        eqb = wcschr(sb + 1, L'=');
    }
    lena = (eqa != NULL) ? (int) (eqa - sa) : (int) wcslen(sa);
    lenb = (eqb != NULL) ? (int) (eqb - sb) : (int) wcslen(sb);
    cmp = CompareStringOrdinal(sa, lena, sb, lenb, TRUE);
    if (cmp == CSTR_LESS_THAN) {
        return -1;
    }
    if (cmp == CSTR_GREATER_THAN) {
        return 1;
    }
    if (cmp == CSTR_EQUAL) {
        return 0;
    }
    return _wcsicmp(sa, sb);
}

/* Merge current process environment with UTF-8 overlay entries into a
 * sorted, double-NUL-terminated UTF-16 environment block (case-insensitive keys). */
static wchar_t *pal_build_merged_env_w(const char *const *overlay) {
    LPWCH base_env = GetEnvironmentStringsW();
    wchar_t **entries = NULL;
    size_t count = 0;
    size_t cap = 0;
    size_t i;
    size_t total_chars = 1; /* final terminating NUL */
    wchar_t *block = NULL;
    wchar_t *dst;

    if (base_env != NULL) {
        const wchar_t *p = base_env;
        while (*p != L'\0') {
            size_t len = wcslen(p);
            if (count == cap) {
                size_t ncap = (cap == 0) ? 64 : (cap * 2);
                wchar_t **ne = (wchar_t **) realloc(entries, ncap * sizeof(*ne));
                if (ne == NULL) {
                    goto fail;
                }
                entries = ne;
                cap = ncap;
            }
            entries[count] = (wchar_t *) malloc((len + 1) * sizeof(wchar_t));
            if (entries[count] == NULL) {
                goto fail;
            }
            memcpy(entries[count], p, (len + 1) * sizeof(wchar_t));
            count++;
            p += len + 1;
        }
        FreeEnvironmentStringsW(base_env);
        base_env = NULL;
    }

    for (i = 0; overlay != NULL && overlay[i] != NULL; i++) {
        const char *eq = strchr(overlay[i], '=');
        wchar_t *wentry;
        const wchar_t *weq;
        size_t key_len;
        size_t j;
        int replaced = 0;

        if (eq == NULL || eq == overlay[i]) {
            continue;
        }
        wentry = pal_utf8_to_wide(overlay[i]);
        if (wentry == NULL) {
            goto fail;
        }
        weq = wcschr(wentry, L'=');
        if (weq == NULL) {
            free(wentry);
            continue;
        }
        key_len = (size_t) (weq - wentry);
        for (j = 0; j < count; j++) {
            const wchar_t *eeq = wcschr(entries[j], L'=');
            if (eeq != NULL && (size_t) (eeq - entries[j]) == key_len &&
                _wcsnicmp(entries[j], wentry, key_len) == 0) {
                free(entries[j]);
                entries[j] = wentry;
                replaced = 1;
                break;
            }
        }
        if (!replaced) {
            if (count == cap) {
                size_t ncap = (cap == 0) ? 64 : (cap * 2);
                wchar_t **ne = (wchar_t **) realloc(entries, ncap * sizeof(*ne));
                if (ne == NULL) {
                    free(wentry);
                    goto fail;
                }
                entries = ne;
                cap = ncap;
            }
            entries[count++] = wentry;
        }
    }

    if (count > 1) {
        qsort(entries, count, sizeof(*entries), pal_win_env_cmp);
    }

    for (i = 0; i < count; i++) {
        total_chars += wcslen(entries[i]) + 1;
    }
    if (count == 0) {
        total_chars = 2;
    }
    block = (wchar_t *) calloc(total_chars, sizeof(wchar_t));
    if (block == NULL) {
        goto fail;
    }
    dst = block;
    for (i = 0; i < count; i++) {
        size_t len = wcslen(entries[i]);
        memcpy(dst, entries[i], (len + 1) * sizeof(wchar_t));
        dst += len + 1;
        free(entries[i]);
    }
    free(entries);
    return block;

fail:
    if (base_env != NULL) {
        FreeEnvironmentStringsW(base_env);
    }
    for (i = 0; i < count; i++) {
        free(entries[i]);
    }
    free(entries);
    free(block);
    return NULL;
}

static const char *pal_shell_basename(const char *shell) {
    const char *base = shell;
    const char *p;
    for (p = shell; *p != '\0'; p++) {
        if (*p == '\\' || *p == '/') {
            base = p + 1;
        }
    }
    return base;
}

static int pal_is_cmd_shell(const char *shell) {
    const char *base = pal_shell_basename(shell);
    return (_stricmp(base, "cmd.exe") == 0 || _stricmp(base, "cmd") == 0);
}

static int pal_is_powershell(const char *shell) {
    const char *base = pal_shell_basename(shell);
    return (_stricmp(base, "powershell.exe") == 0 || _stricmp(base, "powershell") == 0 ||
            _stricmp(base, "pwsh.exe") == 0 || _stricmp(base, "pwsh") == 0);
}

static void pal_win_get_chcp_cmd(char *out, size_t out_cap) {
    wchar_t wdir[MAX_PATH];
    char u8dir[MAX_PATH * 3];
    UINT n = GetSystemWindowsDirectoryW(wdir, (UINT) (sizeof(wdir) / sizeof(wdir[0])));

    if (n > 0u && n < (UINT) (sizeof(wdir) / sizeof(wdir[0])) &&
        pal_wide_to_utf8(wdir, u8dir, sizeof(u8dir)) == 0 &&
        u8dir[0] != '\0' && strchr(u8dir, '"') == NULL) {
        size_t dlen = strlen(u8dir);
        const char *sep = (u8dir[dlen - 1u] == '\\' || u8dir[dlen - 1u] == '/') ? "" : "\\";
        int written = snprintf(out, out_cap, "\"%s%sSystem32\\chcp.com\"", u8dir, sep);
        if (written > 0 && (size_t) written < out_cap) {
            return;
        }
    }
    snprintf(out, out_cap, "%s", "chcp");
}

static size_t pal_win_cp_to_utf8(const uint8_t *src, size_t src_len,
                                 uint8_t *dst, size_t dst_cap,
                                 void *ctx) {
    UINT cp = (ctx != NULL) ? *(const UINT *) ctx : CP_ACP;
    wchar_t stack_w[4100];
    wchar_t *wbuf = stack_w;
    int wcap = (int) (sizeof(stack_w) / sizeof(stack_w[0]));
    int wlen;
    int u8len;

    if (src == NULL || src_len == 0u || dst == NULL || dst_cap == 0u || src_len > (size_t) INT_MAX) {
        return 0u;
    }

    wlen = MultiByteToWideChar(cp, 0, (const char *) src, (int) src_len, wbuf, wcap);
    if (wlen <= 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
        int needed = MultiByteToWideChar(cp, 0, (const char *) src, (int) src_len, NULL, 0);
        if (needed <= 0) {
            return 0u;
        }
        wbuf = (wchar_t *) malloc((size_t) needed * sizeof(wchar_t));
        if (wbuf == NULL) {
            return 0u;
        }
        wlen = MultiByteToWideChar(cp, 0, (const char *) src, (int) src_len, wbuf, needed);
    }
    if (wlen <= 0) {
        if (wbuf != stack_w) {
            free(wbuf);
        }
        return 0u;
    }

    u8len = WideCharToMultiByte(CP_UTF8, 0, wbuf, wlen, (char *) dst,
                                (dst_cap > (size_t) INT_MAX) ? INT_MAX : (int) dst_cap,
                                NULL, NULL);
    if (wbuf != stack_w) {
        free(wbuf);
    }
    return (u8len > 0) ? (size_t) u8len : 0u;
}

static bool pal_win_is_dbcs_lead(uint8_t b, void *ctx) {
    UINT cp = (ctx != NULL) ? *(const UINT *) ctx : CP_ACP;
    return IsDBCSLeadByteEx(cp, (BYTE) b) != FALSE;
}

/* Quote one argument per Win32 CommandLineToArgvW rules for non-cmd shells. */
static char *pal_build_win32_cmdline(const char *shell, const char *flag, const char *arg) {
    size_t slen = strlen(shell);
    size_t flen = strlen(flag);
    size_t alen = strlen(arg);
    /* Worst case: every char in arg is backslash or quote (2x) + surrounding quotes */
    size_t cap = slen + flen + alen * 2u + 16u;
    char *buf = (char *) malloc(cap);
    size_t pos = 0u;
    size_t i;
    size_t bs = 0u;

    if (buf == NULL) {
        return NULL;
    }
    buf[pos++] = '"';
    memcpy(buf + pos, shell, slen);
    pos += slen;
    buf[pos++] = '"';
    buf[pos++] = ' ';
    memcpy(buf + pos, flag, flen);
    pos += flen;
    buf[pos++] = ' ';
    buf[pos++] = '"';

    for (i = 0u; i < alen; i++) {
        if (arg[i] == '\\') {
            bs++;
        } else if (arg[i] == '"') {
            size_t k;
            for (k = 0u; k < bs * 2u + 1u; k++) {
                buf[pos++] = '\\';
            }
            buf[pos++] = '"';
            bs = 0u;
        } else {
            size_t k;
            for (k = 0u; k < bs; k++) {
                buf[pos++] = '\\';
            }
            buf[pos++] = arg[i];
            bs = 0u;
        }
    }
    while (bs > 0u) {
        buf[pos++] = '\\';
        buf[pos++] = '\\';
        bs--;
    }
    buf[pos++] = '"';
    buf[pos] = '\0';
    return buf;
}

/* Spawn a hidden child process attached to a KILL_ON_JOB_CLOSE Job Object.
 * Uses PROC_THREAD_ATTRIBUTE_HANDLE_LIST so only the three stdio pipes are
 * inherited, and starts suspended to avoid racing Job assignment. */
int pal_proc_spawn(pal_proc_t **proc, const pal_spawn_opts_t *opts) {
    SECURITY_ATTRIBUTES sa;
    HANDLE in_rd = NULL, in_wr = NULL;
    HANDLE out_rd = NULL, out_wr = NULL;
    HANDLE err_rd = NULL, err_wr = NULL;
    HANDLE inherit_list[3];
    STARTUPINFOEXW siex;
    LPPROC_THREAD_ATTRIBUTE_LIST attr_list = NULL;
    SIZE_T attr_size = 0;
    PROCESS_INFORMATION pi;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
    wchar_t *cmdline = NULL;
    wchar_t *cwd_w = NULL;
    wchar_t *env_w = NULL;
    DWORD create_flags = CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT;
    const char *shell;
    size_t cmd_buf_len;
    char *cmd_utf8 = NULL;
    pal_proc_t *p = NULL;
    int fail_errno = EIO;

    if (proc == NULL || opts == NULL) {
        errno = EINVAL;
        return -1;
    }
    *proc = NULL;
    if (opts->cmd == NULL || opts->cmd[0] == '\0') {
        errno = EINVAL;
        return -1;
    }

    shell = (opts->shell != NULL && opts->shell[0] != '\0') ? opts->shell : "cmd.exe";
    if (strchr(shell, '"') != NULL) {
        errno = EINVAL;
        return -1;
    }

    p = (pal_proc_t *) calloc(1, sizeof(*p));
    if (p == NULL) {
        errno = ENOMEM;
        return -1;
    }
    InitializeCriticalSection(&p->state_lock);
    InitializeCriticalSection(&p->stdin_lock);
    InitializeCriticalSection(&p->wait_lock);
    p->exit_code = -1;
    {
        UINT acp = GetACP();
        UINT oemcp = GetOEMCP();
        bool is_dbcs = false;

        p->fallback_cp = CP_UTF8;
        if (acp != 0u && acp != CP_UTF8) {
            p->fallback_cp = acp;
        } else if (oemcp != 0u && oemcp != CP_UTF8) {
            p->fallback_cp = oemcp;
        }
        if (p->fallback_cp != CP_UTF8) {
            CPINFO cpi;
            memset(&cpi, 0, sizeof(cpi));
            if (GetCPInfo(p->fallback_cp, &cpi) && cpi.MaxCharSize > 1u) {
                is_dbcs = true;
            }
        }
        opslet_win_out_norm_init(&p->out_norm[0], is_dbcs,
                                 p->fallback_cp != CP_UTF8 ? pal_win_cp_to_utf8 : NULL,
                                 is_dbcs ? pal_win_is_dbcs_lead : NULL,
                                 &p->fallback_cp);
        opslet_win_out_norm_init(&p->out_norm[1], is_dbcs,
                                 p->fallback_cp != CP_UTF8 ? pal_win_cp_to_utf8 : NULL,
                                 is_dbcs ? pal_win_is_dbcs_lead : NULL,
                                 &p->fallback_cp);
    }

    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    if (!CreatePipe(&in_rd, &in_wr, &sa, 0) ||
        !CreatePipe(&out_rd, &out_wr, &sa, 0) ||
        !CreatePipe(&err_rd, &err_wr, &sa, 0)) {
        fail_errno = pal_map_win_err(GetLastError());
        goto fail;
    }
    if (!SetHandleInformation(in_wr, HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(out_rd, HANDLE_FLAG_INHERIT, 0) ||
        !SetHandleInformation(err_rd, HANDLE_FLAG_INHERIT, 0)) {
        fail_errno = pal_map_win_err(GetLastError());
        goto fail;
    }

    if (pal_is_cmd_shell(shell)) {
        char chcp_cmd[MAX_PATH * 3 + 32];
        pal_win_get_chcp_cmd(chcp_cmd, sizeof(chcp_cmd));
        cmd_buf_len = strlen(shell) + strlen(chcp_cmd) + strlen(opts->cmd) + 64u;
        cmd_utf8 = (char *) malloc(cmd_buf_len);
        if (cmd_utf8 == NULL) {
            fail_errno = ENOMEM;
            goto fail;
        }
        snprintf(cmd_utf8, cmd_buf_len, "\"%s\" /D /S /C \"%s 65001 >nul 2>nul & (call ) & %s\"",
                 shell, chcp_cmd, opts->cmd);
    } else if (pal_is_powershell(shell)) {
        static const char k_ps_utf8_prefix[] =
            "$__opslet_u8=New-Object System.Text.UTF8Encoding($false);"
            "$OutputEncoding=$__opslet_u8;"
            "try{[Console]::InputEncoding=$__opslet_u8;[Console]::OutputEncoding=$__opslet_u8}catch{};"
            "Remove-Variable __opslet_u8 -ErrorAction SilentlyContinue; ";
        size_t ps_cap = sizeof(k_ps_utf8_prefix) + strlen(opts->cmd) + 1u;
        char *ps_cmd = (char *) malloc(ps_cap);
        if (ps_cmd == NULL) {
            fail_errno = ENOMEM;
            goto fail;
        }
        memcpy(ps_cmd, k_ps_utf8_prefix, sizeof(k_ps_utf8_prefix) - 1u);
        memcpy(ps_cmd + (sizeof(k_ps_utf8_prefix) - 1u), opts->cmd, strlen(opts->cmd) + 1u);
        cmd_utf8 = pal_build_win32_cmdline(
            shell, "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command", ps_cmd);
        free(ps_cmd);
        if (cmd_utf8 == NULL) {
            fail_errno = ENOMEM;
            goto fail;
        }
    } else {
        cmd_utf8 = pal_build_win32_cmdline(shell, "-c", opts->cmd);
        if (cmd_utf8 == NULL) {
            fail_errno = ENOMEM;
            goto fail;
        }
    }

    cmdline = pal_utf8_to_wide(cmd_utf8);
    free(cmd_utf8);
    cmd_utf8 = NULL;
    if (cmdline == NULL) {
        fail_errno = EINVAL;
        goto fail;
    }

    if (opts->cwd != NULL && opts->cwd[0] != '\0') {
        cwd_w = pal_utf8_to_wide(opts->cwd);
        if (cwd_w == NULL) {
            fail_errno = EINVAL;
            goto fail;
        }
    }

    if (opts->envp != NULL) {
        env_w = pal_build_merged_env_w(opts->envp);
        if (env_w == NULL) {
            fail_errno = ENOMEM;
            goto fail;
        }
        create_flags |= CREATE_UNICODE_ENVIRONMENT;
    }

    p->job = CreateJobObjectW(NULL, NULL);
    if (p->job != NULL) {
        memset(&jeli, 0, sizeof(jeli));
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        (void) SetInformationJobObject(p->job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
    }

    InitializeProcThreadAttributeList(NULL, 1, 0, &attr_size);
    if (attr_size == 0) {
        fail_errno = pal_map_win_err(GetLastError());
        goto fail;
    }
    attr_list = (LPPROC_THREAD_ATTRIBUTE_LIST) malloc(attr_size);
    if (attr_list == NULL || !InitializeProcThreadAttributeList(attr_list, 1, 0, &attr_size)) {
        fail_errno = (attr_list == NULL) ? ENOMEM : pal_map_win_err(GetLastError());
        free(attr_list);
        attr_list = NULL;
        goto fail;
    }
    inherit_list[0] = in_rd;
    inherit_list[1] = out_wr;
    inherit_list[2] = err_wr;
    if (!UpdateProcThreadAttribute(attr_list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   inherit_list, sizeof(inherit_list), NULL, NULL)) {
        fail_errno = pal_map_win_err(GetLastError());
        goto fail;
    }

    memset(&siex, 0, sizeof(siex));
    siex.StartupInfo.cb = sizeof(siex);
    siex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    siex.StartupInfo.hStdInput = in_rd;
    siex.StartupInfo.hStdOutput = out_wr;
    siex.StartupInfo.hStdError = err_wr;
    siex.lpAttributeList = attr_list;

    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessW(NULL, cmdline, NULL, NULL, TRUE,
                        create_flags,
                        env_w, cwd_w, &siex.StartupInfo, &pi)) {
        fail_errno = pal_map_win_err(GetLastError());
        goto fail;
    }

    if (p->job != NULL && !AssignProcessToJobObject(p->job, pi.hProcess)) {
        /* On older Windows or non-nested parent Jobs, retry once with CREATE_BREAKAWAY_FROM_JOB */
        PROCESS_INFORMATION pi2;
        memset(&pi2, 0, sizeof(pi2));
        if (CreateProcessW(NULL, cmdline, NULL, NULL, TRUE,
                           create_flags | CREATE_BREAKAWAY_FROM_JOB,
                           env_w, cwd_w, &siex.StartupInfo, &pi2)) {
            if (AssignProcessToJobObject(p->job, pi2.hProcess)) {
                (void) TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                pi = pi2;
            } else {
                (void) TerminateProcess(pi2.hProcess, 1);
                CloseHandle(pi2.hThread);
                CloseHandle(pi2.hProcess);
                pal_close_handle(&p->job);
            }
        } else {
            pal_close_handle(&p->job);
        }
    }
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    DeleteProcThreadAttributeList(attr_list);
    free(attr_list);
    pal_close_handle(&in_rd);
    pal_close_handle(&out_wr);
    pal_close_handle(&err_wr);
    free(cmdline);
    free(cwd_w);
    free(env_w);

    p->process = pi.hProcess;
    p->stdin_wr = in_wr;
    p->stdout_rd = out_rd;
    p->stderr_rd = err_rd;
    *proc = p;
    return 0;

fail:
    if (attr_list != NULL) {
        DeleteProcThreadAttributeList(attr_list);
        free(attr_list);
    }
    free(cmd_utf8);
    free(cmdline);
    free(cwd_w);
    free(env_w);
    pal_close_handle(&in_rd);
    pal_close_handle(&in_wr);
    pal_close_handle(&out_rd);
    pal_close_handle(&out_wr);
    pal_close_handle(&err_rd);
    pal_close_handle(&err_wr);
    pal_close_handle(&p->job);
    DeleteCriticalSection(&p->wait_lock);
    DeleteCriticalSection(&p->stdin_lock);
    DeleteCriticalSection(&p->state_lock);
    free(p);
    errno = fail_errno;
    return -1;
}

int pal_proc_write_stdin(pal_proc_t *proc, const void *buf, size_t len) {
    const unsigned char *ptr = (const unsigned char *) buf;
    size_t written = 0;

    if (proc == NULL || (buf == NULL && len > 0)) {
        return -1;
    }
    if (len == 0) {
        return 0;
    }

    EnterCriticalSection(&proc->stdin_lock);
    while (written < len) {
        HANDLE h;
        int closing;
        DWORD chunk = (len - written > 0x7FFFFFFFU) ? 0x7FFFFFFFU : (DWORD) (len - written);
        DWORD n = 0;

        EnterCriticalSection(&proc->state_lock);
        closing = proc->stdin_closing;
        h = proc->stdin_wr;
        LeaveCriticalSection(&proc->state_lock);

        if (closing || h == NULL) {
            LeaveCriticalSection(&proc->stdin_lock);
            errno = EPIPE;
            return -1;
        }
        if (!WriteFile(h, ptr + written, chunk, &n, NULL) || n == 0) {
            LeaveCriticalSection(&proc->stdin_lock);
            errno = EPIPE;
            return -1;
        }
        written += (size_t) n;
    }
    LeaveCriticalSection(&proc->stdin_lock);
    return (written > (size_t) INT_MAX) ? INT_MAX : (int) written;
}

void pal_proc_close_stdin(pal_proc_t *proc) {
    HANDLE h = NULL;
    if (proc == NULL) {
        return;
    }
    /* Mark closing first, then loop CancelIoEx under state_lock until stdin_lock
     * is acquired so a writer preempted between state_lock and WriteFile cannot
     * miss the cancellation and deadlock. */
    EnterCriticalSection(&proc->state_lock);
    proc->stdin_closing = 1;
    if (proc->stdin_wr != NULL) {
        (void) CancelIoEx(proc->stdin_wr, NULL);
    }
    LeaveCriticalSection(&proc->state_lock);

    while (!TryEnterCriticalSection(&proc->stdin_lock)) {
        EnterCriticalSection(&proc->state_lock);
        if (proc->stdin_wr != NULL) {
            (void) CancelIoEx(proc->stdin_wr, NULL);
        }
        LeaveCriticalSection(&proc->state_lock);
        Sleep(1);
    }

    EnterCriticalSection(&proc->state_lock);
    h = proc->stdin_wr;
    proc->stdin_wr = NULL;
    LeaveCriticalSection(&proc->state_lock);
    LeaveCriticalSection(&proc->stdin_lock);

    pal_close_handle(&h);
}

int pal_proc_read_output(pal_proc_t *proc, int stream, void *buf, size_t cap) {
    HANDLE h;
    int idx;
    size_t max_ret;
    size_t ready;

    if (proc == NULL || buf == NULL || cap == 0u || (stream != 1 && stream != 2)) {
        return -1;
    }
    idx = stream - 1;
    max_ret = (cap > (size_t) INT_MAX) ? (size_t) INT_MAX : cap;

    ready = opslet_win_out_norm_drain(&proc->out_norm[idx], (uint8_t *) buf, max_ret);
    if (ready > 0u) {
        return (int) ready;
    }
    if (proc->out_eof[idx]) {
        return 0;
    }

    EnterCriticalSection(&proc->state_lock);
    h = (stream == 1) ? proc->stdout_rd : proc->stderr_rd;
    LeaveCriticalSection(&proc->state_lock);
    if (h == NULL) {
        return -1;
    }

    for (;;) {
        uint8_t raw[OPSLET_WIN_NORM_RAW_CHUNK];
        DWORD n = 0;
        if (!ReadFile(h, raw, (DWORD) sizeof(raw), &n, NULL)) {
            if (GetLastError() == ERROR_BROKEN_PIPE) {
                proc->out_eof[idx] = true;
                opslet_win_out_norm_flush_tail(&proc->out_norm[idx]);
                ready = opslet_win_out_norm_drain(&proc->out_norm[idx], (uint8_t *) buf, max_ret);
                return (int) ready;
            }
            return -1;
        }
        if (n == 0u) {
            proc->out_eof[idx] = true;
            opslet_win_out_norm_flush_tail(&proc->out_norm[idx]);
            ready = opslet_win_out_norm_drain(&proc->out_norm[idx], (uint8_t *) buf, max_ret);
            return (int) ready;
        }
        opslet_win_out_norm_feed(&proc->out_norm[idx], raw, (size_t) n);
        ready = opslet_win_out_norm_drain(&proc->out_norm[idx], (uint8_t *) buf, max_ret);
        if (ready > 0u) {
            return (int) ready;
        }
    }
}

int pal_proc_read_output_timeout(pal_proc_t *proc, int stream,
                                 void *buf, size_t cap, int timeout_ms) {
    HANDLE h;
    int idx;
    size_t max_ret;
    size_t ready;
    uint64_t deadline;

    if (proc == NULL || buf == NULL || cap == 0u || (stream != 1 && stream != 2)) {
        return -1;
    }
    if (timeout_ms < 0) {
        return pal_proc_read_output(proc, stream, buf, cap);
    }
    idx = stream - 1;
    max_ret = (cap > (size_t) INT_MAX) ? (size_t) INT_MAX : cap;

    ready = opslet_win_out_norm_drain(&proc->out_norm[idx], (uint8_t *) buf, max_ret);
    if (ready > 0u) {
        return (int) ready;
    }
    if (proc->out_eof[idx]) {
        return 0;
    }

    EnterCriticalSection(&proc->state_lock);
    h = (stream == 1) ? proc->stdout_rd : proc->stderr_rd;
    LeaveCriticalSection(&proc->state_lock);
    if (h == NULL) {
        return -1;
    }

    deadline = pal_time_ms() + (uint64_t) timeout_ms;
    for (;;) {
        DWORD avail = 0;
        if (!PeekNamedPipe(h, NULL, 0, NULL, &avail, NULL)) {
            DWORD err = GetLastError();
            if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED) {
                proc->out_eof[idx] = true;
                opslet_win_out_norm_flush_tail(&proc->out_norm[idx]);
                ready = opslet_win_out_norm_drain(&proc->out_norm[idx], (uint8_t *) buf, max_ret);
                return (int) ready;
            }
            return -1;
        }
        if (avail > 0u) {
            uint8_t raw[OPSLET_WIN_NORM_RAW_CHUNK];
            DWORD to_read = (avail > (DWORD) sizeof(raw)) ? (DWORD) sizeof(raw) : avail;
            DWORD n = 0;
            if (!ReadFile(h, raw, to_read, &n, NULL)) {
                if (GetLastError() == ERROR_BROKEN_PIPE) {
                    proc->out_eof[idx] = true;
                    opslet_win_out_norm_flush_tail(&proc->out_norm[idx]);
                    ready = opslet_win_out_norm_drain(&proc->out_norm[idx], (uint8_t *) buf, max_ret);
                    return (int) ready;
                }
                return -1;
            }
            if (n == 0u) {
                proc->out_eof[idx] = true;
                opslet_win_out_norm_flush_tail(&proc->out_norm[idx]);
                ready = opslet_win_out_norm_drain(&proc->out_norm[idx], (uint8_t *) buf, max_ret);
                return (int) ready;
            }
            opslet_win_out_norm_feed(&proc->out_norm[idx], raw, (size_t) n);
            ready = opslet_win_out_norm_drain(&proc->out_norm[idx], (uint8_t *) buf, max_ret);
            if (ready > 0u) {
                return (int) ready;
            }
        }
        {
            uint64_t now = pal_time_ms();
            uint64_t rem;
            if (timeout_ms == 0 || now >= deadline) {
                if (proc->out_norm[idx].tail_len > 0u) {
                    opslet_win_out_norm_flush_tail(&proc->out_norm[idx]);
                    ready = opslet_win_out_norm_drain(&proc->out_norm[idx], (uint8_t *) buf, max_ret);
                    if (ready > 0u) {
                        return (int) ready;
                    }
                }
                return PAL_READ_TIMEOUT;
            }
            rem = deadline - now;
            Sleep(rem > 10ULL ? 10u : (DWORD) rem);
        }
    }
}

/* Terminate the entire Job Object (all descendants, even after the shell leader
 * has exited) or fall back to TerminateProcess if Job assignment failed. */
int pal_proc_kill_tree(pal_proc_t *proc) {
    BOOL ok = TRUE;
    if (proc == NULL) {
        return -1;
    }
    EnterCriticalSection(&proc->state_lock);
    if (proc->job != NULL) {
        ok = TerminateJobObject(proc->job, 137);
    } else if (!proc->exited && proc->process != NULL) {
        ok = TerminateProcess(proc->process, 137);
        if (!ok && WaitForSingleObject(proc->process, 0) == WAIT_OBJECT_0) {
            ok = TRUE;
        }
    }
    LeaveCriticalSection(&proc->state_lock);
    return ok ? 0 : -1;
}

/* Wait for child exit and cache the exit code under wait_lock/state_lock. */
int pal_proc_wait(pal_proc_t *proc, int *exit_code) {
    HANDLE h;
    DWORD code = 0;

    if (proc == NULL) {
        return -1;
    }

    EnterCriticalSection(&proc->wait_lock);

    EnterCriticalSection(&proc->state_lock);
    if (proc->exited) {
        int cached = proc->exit_code;
        LeaveCriticalSection(&proc->state_lock);
        LeaveCriticalSection(&proc->wait_lock);
        if (exit_code != NULL) {
            *exit_code = cached;
        }
        return 0;
    }
    h = proc->process;
    LeaveCriticalSection(&proc->state_lock);

    if (h == NULL || WaitForSingleObject(h, INFINITE) != WAIT_OBJECT_0) {
        LeaveCriticalSection(&proc->wait_lock);
        return -1;
    }
    if (!GetExitCodeProcess(h, &code)) {
        LeaveCriticalSection(&proc->wait_lock);
        return -1;
    }

    EnterCriticalSection(&proc->state_lock);
    proc->exited = 1;
    proc->exit_code = (int) code;
    LeaveCriticalSection(&proc->state_lock);

    LeaveCriticalSection(&proc->wait_lock);

    if (exit_code != NULL) {
        *exit_code = (int) code;
    }
    return 0;
}

void pal_proc_destroy(pal_proc_t *proc) {
    int need_cleanup = 0;

    if (proc == NULL) {
        return;
    }
    pal_proc_close_stdin(proc);

    EnterCriticalSection(&proc->state_lock);
    need_cleanup = (!proc->exited && proc->process != NULL);
    LeaveCriticalSection(&proc->state_lock);

    if (need_cleanup) {
        (void) pal_proc_kill_tree(proc);
        (void) pal_proc_wait(proc, NULL);
    }

    EnterCriticalSection(&proc->state_lock);
    if (proc->job != NULL) {
        (void) TerminateJobObject(proc->job, 137);
    }
    pal_close_handle(&proc->stdout_rd);
    pal_close_handle(&proc->stderr_rd);
    pal_close_handle(&proc->process);
    pal_close_handle(&proc->job);
    LeaveCriticalSection(&proc->state_lock);

    DeleteCriticalSection(&proc->wait_lock);
    DeleteCriticalSection(&proc->stdin_lock);
    DeleteCriticalSection(&proc->state_lock);
    free(proc);
}

int pal_file_atomic_rename(const char *tmp_path, const char *final_path) {
    wchar_t *src;
    wchar_t *dst;
    BOOL ok;
    DWORD err = 0;

    if (tmp_path == NULL || final_path == NULL) {
        errno = EINVAL;
        return -1;
    }
    src = pal_utf8_to_wide(tmp_path);
    dst = pal_utf8_to_wide(final_path);
    if (src == NULL || dst == NULL) {
        free(src);
        free(dst);
        errno = EINVAL;
        return -1;
    }
    ok = MoveFileExW(src, dst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    if (!ok) {
        err = GetLastError();
    }
    free(src);
    free(dst);
    if (!ok) {
        errno = pal_map_win_err(err);
        return -1;
    }
    return 0;
}

int pal_file_atomic_publish(const char *tmp_path, const char *final_path, bool overwrite) {
    wchar_t *src;
    wchar_t *dst;
    DWORD flags;
    BOOL ok = FALSE;
    DWORD err = 0;
    bool cleared_readonly = false;
    DWORD saved_attrs = 0;
    int attempt;

    if (tmp_path == NULL || final_path == NULL) {
        errno = EINVAL;
        return PAL_PUBLISH_ERR;
    }
    src = pal_utf8_to_wide(tmp_path);
    dst = pal_utf8_to_wide(final_path);
    if (src == NULL || dst == NULL) {
        free(src);
        free(dst);
        errno = EINVAL;
        return PAL_PUBLISH_ERR;
    }
    flags = MOVEFILE_WRITE_THROUGH;
    if (overwrite) {
        flags |= MOVEFILE_REPLACE_EXISTING;
    }
    for (attempt = 0; attempt < 5; attempt++) {
        ok = MoveFileExW(src, dst, flags);
        if (ok) {
            break;
        }
        err = GetLastError();
        if (!overwrite && (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS)) {
            break;
        }
        if (overwrite && err == ERROR_ACCESS_DENIED && !cleared_readonly) {
            DWORD attrs = GetFileAttributesW(dst);
            if (attrs != INVALID_FILE_ATTRIBUTES &&
                (attrs & FILE_ATTRIBUTE_READONLY) != 0 &&
                (attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0 &&
                SetFileAttributesW(dst, attrs & ~FILE_ATTRIBUTE_READONLY)) {
                cleared_readonly = true;
                saved_attrs = attrs;
                continue;
            }
            break;
        }
        if (err == ERROR_SHARING_VIOLATION && attempt < 4) {
            Sleep(10);
            continue;
        }
        break;
    }
    if (!ok && cleared_readonly) {
        (void) SetFileAttributesW(dst, saved_attrs);
    }
    free(src);
    free(dst);
    if (ok) {
        return PAL_PUBLISH_OK;
    }
    errno = pal_map_win_err(err);
    if (!overwrite && (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS)) {
        return PAL_PUBLISH_EXISTS;
    }
    return PAL_PUBLISH_ERR;
}

int pal_file_remove(const char *path) {
    wchar_t *wpath;
    BOOL ok;
    DWORD err = 0;

    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }
    wpath = pal_utf8_to_wide(path);
    if (wpath == NULL) {
        errno = EINVAL;
        return -1;
    }
    ok = DeleteFileW(wpath);
    if (!ok) {
        err = GetLastError();
    }
    free(wpath);
    if (!ok) {
        errno = pal_map_win_err(err);
        return -1;
    }
    return 0;
}

int pal_file_chmod(const char *path, uint32_t mode) {
    (void) path;
    (void) mode;
    return 0;
}

static uint64_t pal_win_filetime_to_ms(const FILETIME *ft) {
    ULARGE_INTEGER ui;
    const uint64_t EPOCH_DIFF_100NS = 116444736000000000ULL;
    if (ft == NULL) {
        return 0u;
    }
    ui.LowPart = ft->dwLowDateTime;
    ui.HighPart = ft->dwHighDateTime;
    if (ui.QuadPart < EPOCH_DIFF_100NS) {
        return 0u;
    }
    return (ui.QuadPart - EPOCH_DIFF_100NS) / 10000ULL;
}

int pal_file_seek(FILE *fp, uint64_t offset) {
    if (fp == NULL || offset > (uint64_t) INT64_MAX) {
        errno = EINVAL;
        return -1;
    }
    return _fseeki64(fp, (__int64) offset, SEEK_SET) == 0 ? 0 : -1;
}

int pal_file_truncate(FILE *fp, uint64_t size) {
    int fd;
    if (fp == NULL || size > (uint64_t) INT64_MAX) {
        errno = EINVAL;
        return -1;
    }
    if (fflush(fp) != 0) {
        return -1;
    }
    fd = _fileno(fp);
    if (fd < 0) {
        return -1;
    }
    if (_chsize_s(fd, (__int64) size) != 0) {
        return -1;
    }
    clearerr(fp);
    return _fseeki64(fp, (__int64) size, SEEK_SET) == 0 ? 0 : -1;
}

int pal_file_stat_fp(FILE *fp, uint64_t *out_size, uint64_t *out_mtime_ms) {
    int fd;
    intptr_t osf;
    BY_HANDLE_FILE_INFORMATION bhfi;
    if (fp == NULL) {
        errno = EINVAL;
        return -1;
    }
    fd = _fileno(fp);
    if (fd < 0) {
        return -1;
    }
    osf = _get_osfhandle(fd);
    if (osf == -1) {
        return -1;
    }
    if (!GetFileInformationByHandle((HANDLE) osf, &bhfi)) {
        errno = pal_map_win_err(GetLastError());
        return -1;
    }
    if (out_size != NULL) {
        *out_size = ((uint64_t) bhfi.nFileSizeHigh << 32) | (uint64_t) bhfi.nFileSizeLow;
    }
    if (out_mtime_ms != NULL) {
        *out_mtime_ms = pal_win_filetime_to_ms(&bhfi.ftLastWriteTime);
    }
    return 0;
}

int pal_path_stat(const char *path, bool follow_links, pal_stat_t *out) {
    wchar_t *wpath;
    WIN32_FILE_ATTRIBUTE_DATA fad;

    if (path == NULL || path[0] == '\0' || out == NULL) {
        errno = EINVAL;
        return -1;
    }
    memset(out, 0, sizeof(*out));
    wpath = pal_utf8_to_wide(path);
    if (wpath == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (pal_win_is_device_path(wpath)) {
        free(wpath);
        errno = EINVAL;
        return -1;
    }
    if (!GetFileAttributesExW(wpath, GetFileExInfoStandard, &fad)) {
        DWORD err = GetLastError();
        free(wpath);
        errno = pal_map_win_err(err);
        return -1;
    }

    if (follow_links && (fad.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        HANDLE h = CreateFileW(wpath, 0,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        BY_HANDLE_FILE_INFORMATION bhfi;
        DWORD ftype;
        free(wpath);
        if (h == INVALID_HANDLE_VALUE) {
            errno = pal_map_win_err(GetLastError());
            return -1;
        }
        ftype = GetFileType(h);
        if (!GetFileInformationByHandle(h, &bhfi)) {
            DWORD err = GetLastError();
            CloseHandle(h);
            errno = pal_map_win_err(err);
            return -1;
        }
        CloseHandle(h);
        out->is_link = false;
        out->is_dir = (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        out->is_reg = !out->is_dir &&
                      (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DEVICE) == 0 &&
                      ftype == FILE_TYPE_DISK;
        out->size = ((uint64_t) bhfi.nFileSizeHigh << 32) | (uint64_t) bhfi.nFileSizeLow;
        out->mode = out->is_dir ? 0755u : 0644u;
        out->mtime_ms = pal_win_filetime_to_ms(&bhfi.ftLastWriteTime);
        return 0;
    }

    {
        bool is_link = (!follow_links &&
                        (fad.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
                        pal_win_is_link_reparse(wpath));
        bool is_dir = !is_link && ((fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0);
        bool is_reg = !is_link && !is_dir &&
                      ((fad.dwFileAttributes & FILE_ATTRIBUTE_DEVICE) == 0);
        if (is_reg) {
            DWORD hflags = FILE_FLAG_BACKUP_SEMANTICS |
                           (follow_links ? 0u : FILE_FLAG_OPEN_REPARSE_POINT);
            HANDLE h = CreateFileW(wpath, 0,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, OPEN_EXISTING, hflags, NULL);
            if (h != INVALID_HANDLE_VALUE) {
                if (GetFileType(h) != FILE_TYPE_DISK) {
                    is_reg = false;
                }
                CloseHandle(h);
            } else {
                is_reg = false;
            }
        }
        free(wpath);
        out->is_link = is_link;
        out->is_dir = is_dir;
        out->is_reg = is_reg;
        out->size = ((uint64_t) fad.nFileSizeHigh << 32) | (uint64_t) fad.nFileSizeLow;
        out->mode = out->is_dir ? 0755u : 0644u;
        out->mtime_ms = pal_win_filetime_to_ms(&fad.ftLastWriteTime);
        return 0;
    }
}

int pal_path_realpath(const char *path, char *out, size_t out_cap) {
    wchar_t *wpath;
    HANDLE h;
    DWORD needed;
    wchar_t *wbuf;
    DWORD got;
    DWORD get_err = 0;
    wchar_t *norm;
    size_t nlen;
    int rc;

    if (path == NULL || path[0] == '\0' || out == NULL || out_cap == 0u) {
        errno = EINVAL;
        return -1;
    }
    wpath = pal_utf8_to_wide(path);
    if (wpath == NULL) {
        errno = EINVAL;
        return -1;
    }

    h = CreateFileW(wpath, 0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) {
        errno = pal_map_win_err(GetLastError());
        return -1;
    }

    needed = GetFinalPathNameByHandleW(h, NULL, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (needed == 0) {
        DWORD err = GetLastError();
        CloseHandle(h);
        errno = pal_map_win_err(err);
        return -1;
    }
    wbuf = (wchar_t *) calloc((size_t) needed + 1u, sizeof(wchar_t));
    if (wbuf == NULL) {
        CloseHandle(h);
        errno = ENOMEM;
        return -1;
    }
    got = GetFinalPathNameByHandleW(h, wbuf, needed + 1u, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (got == 0) {
        get_err = GetLastError();
    }
    CloseHandle(h);
    if (got == 0 || got > needed) {
        free(wbuf);
        errno = (got == 0) ? pal_map_win_err(get_err) : ERANGE;
        return -1;
    }

    norm = wbuf;
    if (wcsncmp(norm, L"\\\\?\\UNC\\", 8) == 0) {
        /* Turn "\\?\UNC\server\share" into "\\server\share" */
        norm += 6;
        norm[0] = L'\\';
    } else if (wcsncmp(norm, L"\\\\?\\", 4) == 0 &&
               norm[4] != L'\0' && norm[5] == L':') {
        norm += 4;
    }

    if (norm[0] >= L'a' && norm[0] <= L'z' && norm[1] == L':') {
        norm[0] = (wchar_t) (norm[0] - L'a' + L'A');
    }

    nlen = wcslen(norm);
    while (nlen > 1u && norm[nlen - 1u] == L'\\') {
        if (nlen == 3u && norm[1] == L':') {
            break;
        }
        norm[--nlen] = L'\0';
    }

    rc = pal_wide_to_utf8(norm, out, out_cap);
    free(wbuf);
    return rc;
}

FILE *pal_file_open_excl(const char *path) {
    wchar_t *wpath;
    int fd;
    FILE *fp;

    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return NULL;
    }
    wpath = pal_utf8_to_wide(path);
    if (wpath == NULL) {
        errno = EINVAL;
        return NULL;
    }
    fd = _wopen(wpath, _O_CREAT | _O_EXCL | _O_WRONLY | _O_BINARY | _O_NOINHERIT,
                _S_IREAD | _S_IWRITE);
    if (fd < 0) {
        int saved = errno;
        free(wpath);
        errno = saved;
        return NULL;
    }
    fp = _fdopen(fd, "wb");
    if (fp == NULL) {
        int saved = errno;
        _close(fd);
        (void) DeleteFileW(wpath);
        free(wpath);
        errno = saved;
        return NULL;
    }
    free(wpath);
    return fp;
}

FILE *pal_file_open_rw_existing(const char *path) {
    wchar_t *wpath;
    HANDLE probe;
    HANDLE h;
    BY_HANDLE_FILE_INFORMATION bhfi;
    int fd;
    FILE *fp;

    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return NULL;
    }
    wpath = pal_utf8_to_wide(path);
    if (wpath == NULL) {
        errno = EINVAL;
        return NULL;
    }
    if (pal_win_is_device_path(wpath)) {
        free(wpath);
        errno = EINVAL;
        return NULL;
    }
    probe = CreateFileW(wpath, FILE_READ_ATTRIBUTES,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        NULL, OPEN_EXISTING,
                        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                        NULL);
    free(wpath);
    if (probe == INVALID_HANDLE_VALUE) {
        errno = pal_map_win_err(GetLastError());
        return NULL;
    }
    if (GetFileType(probe) != FILE_TYPE_DISK || !GetFileInformationByHandle(probe, &bhfi)) {
        CloseHandle(probe);
        errno = EINVAL;
        return NULL;
    }
    if ((bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
        pal_win_handle_is_link_reparse(probe)) {
        CloseHandle(probe);
        errno = ELOOP;
        return NULL;
    }
    if ((bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        CloseHandle(probe);
        errno = EISDIR;
        return NULL;
    }
    h = ReOpenFile(probe, GENERIC_READ | GENERIC_WRITE,
                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                   FILE_ATTRIBUTE_NORMAL);
    CloseHandle(probe);
    if (h == INVALID_HANDLE_VALUE) {
        errno = pal_map_win_err(GetLastError());
        return NULL;
    }
    fd = _open_osfhandle((intptr_t) h, _O_RDWR | _O_BINARY);
    if (fd < 0) {
        CloseHandle(h);
        errno = EMFILE;
        return NULL;
    }
    fp = _fdopen(fd, "r+b");
    if (fp == NULL) {
        int saved = errno;
        _close(fd);
        errno = saved;
        return NULL;
    }
    return fp;
}

FILE *pal_file_open_read_reg_ex(const char *path, bool follow_links,
                                uint64_t *out_size, uint32_t *out_mode,
                                uint64_t *out_mtime_ms) {
    wchar_t *wpath;
    HANDLE probe;
    HANDLE h;
    DWORD probe_flags;
    DWORD reopen_flags;
    BY_HANDLE_FILE_INFORMATION bhfi;
    LARGE_INTEGER li;
    int fd;
    FILE *fp;

    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return NULL;
    }
    wpath = pal_utf8_to_wide(path);
    if (wpath == NULL) {
        errno = EINVAL;
        return NULL;
    }
    if (pal_win_is_device_path(wpath)) {
        free(wpath);
        errno = EINVAL;
        return NULL;
    }

    /* Probe with FILE_READ_ATTRIBUTES first to reject named pipes, char devices,
     * directories, and link reparse points without blocking on GENERIC_READ, then
     * upgrade the same handle in-place via ReOpenFile() without re-resolving path. */
    probe_flags = FILE_FLAG_BACKUP_SEMANTICS |
                  (follow_links ? 0u : FILE_FLAG_OPEN_REPARSE_POINT);
    probe = CreateFileW(wpath, FILE_READ_ATTRIBUTES,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        NULL, OPEN_EXISTING, probe_flags, NULL);
    free(wpath);
    if (probe == INVALID_HANDLE_VALUE) {
        errno = pal_map_win_err(GetLastError());
        return NULL;
    }

    if (GetFileType(probe) != FILE_TYPE_DISK) {
        CloseHandle(probe);
        errno = EINVAL;
        return NULL;
    }
    if (!GetFileInformationByHandle(probe, &bhfi)) {
        DWORD err = GetLastError();
        CloseHandle(probe);
        errno = pal_map_win_err(err);
        return NULL;
    }
    if (!follow_links && (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        if (pal_win_handle_is_link_reparse(probe)) {
            CloseHandle(probe);
            errno = ELOOP;
            return NULL;
        }
    }
    if ((bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        CloseHandle(probe);
        errno = EISDIR;
        return NULL;
    }
    if ((bhfi.dwFileAttributes & FILE_ATTRIBUTE_DEVICE) != 0) {
        CloseHandle(probe);
        errno = EINVAL;
        return NULL;
    }

    reopen_flags = FILE_FLAG_SEQUENTIAL_SCAN;
    if (!follow_links && (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
        reopen_flags |= FILE_FLAG_OPEN_REPARSE_POINT;
    }
    h = ReOpenFile(probe, GENERIC_READ,
                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                   reopen_flags);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        CloseHandle(probe);
        errno = pal_map_win_err(err);
        return NULL;
    }
    CloseHandle(probe);

    if (GetFileType(h) != FILE_TYPE_DISK) {
        CloseHandle(h);
        errno = EINVAL;
        return NULL;
    }
    if (!GetFileSizeEx(h, &li) || li.QuadPart < 0) {
        CloseHandle(h);
        errno = EIO;
        return NULL;
    }

    fd = _open_osfhandle((intptr_t) h, _O_RDONLY | _O_BINARY);
    if (fd < 0) {
        CloseHandle(h);
        errno = EMFILE;
        return NULL;
    }

    fp = _fdopen(fd, "rb");
    if (fp == NULL) {
        int saved = errno;
        _close(fd);
        errno = saved;
        return NULL;
    }
    if (out_size != NULL) {
        *out_size = (uint64_t) li.QuadPart;
    }
    if (out_mode != NULL) {
        *out_mode = 0644u;
    }
    if (out_mtime_ms != NULL) {
        *out_mtime_ms = pal_win_filetime_to_ms(&bhfi.ftLastWriteTime);
    }
    return fp;
}

FILE *pal_file_open_read_reg(const char *path, bool follow_links,
                             uint64_t *out_size, uint32_t *out_mode) {
    return pal_file_open_read_reg_ex(path, follow_links, out_size, out_mode, NULL);
}

#endif /* _WIN32 */
