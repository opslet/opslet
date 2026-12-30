/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#else
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "client_internal.h"

#include "opslet/fmt.h"
#include "opslet/pal.h"
#include "opslet/utf8_win.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <process.h>
#include <windows.h>
#else
#include <poll.h>
#include <signal.h>
#include <unistd.h>
#endif

/* =========================================================================
 * Signal & cross-platform stdio handling
 * ========================================================================= */

#ifdef _WIN32
#define CLI_WIN_STDIO_CHUNK 16384u

static volatile LONG g_cli_sigint = 0;
static volatile LONG g_cli_main_stdin_reading = 0;
static HANDLE g_cli_main_thread = NULL;
static opslet_utf8_to_u16_stream_t g_cli_out_u16[2]; /* 0=stdout, 1=stderr */
static cli_win_con_in_t g_cli_main_con_in;

static bool cli_win_handle_is_console(DWORD std_id) {
    HANDLE h = GetStdHandle(std_id);
    DWORD mode = 0;
    return h != NULL && h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode) != 0;
}

static BOOL WINAPI cli_console_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT) {
        InterlockedExchange(&g_cli_sigint, 1);
        if (g_cli_main_thread != NULL) {
            /* Bounded short retry closes the window between setting
             * g_cli_main_stdin_reading=1 and entering ReadFile(). */
            int attempt;
            for (attempt = 0; attempt < 20; attempt++) {
                if (InterlockedCompareExchange(&g_cli_main_stdin_reading, 0, 0) == 0) {
                    break;
                }
                if (CancelSynchronousIo(g_cli_main_thread)) {
                    break;
                }
                Sleep(1);
            }
        }
        return TRUE;
    }
    return FALSE;
}

void cli_install_signal_handlers(void) {
    if (g_cli_main_thread == NULL) {
        (void) DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                               GetCurrentProcess(), &g_cli_main_thread,
                               0, FALSE, DUPLICATE_SAME_ACCESS);
    }
    (void) SetConsoleCtrlHandler(cli_console_ctrl_handler, TRUE);
}

void cli_stdio_init(void) {
    int fd;
    opslet_utf8_to_u16_init(&g_cli_out_u16[0]);
    opslet_utf8_to_u16_init(&g_cli_out_u16[1]);
    memset(&g_cli_main_con_in, 0, sizeof(g_cli_main_con_in));

    fd = _fileno(stdin);
    if (fd >= 0 && !cli_win_handle_is_console(STD_INPUT_HANDLE)) {
        (void) _setmode(fd, _O_BINARY);
    }
    fd = _fileno(stdout);
    if (fd >= 0 && !cli_win_handle_is_console(STD_OUTPUT_HANDLE)) {
        (void) _setmode(fd, _O_BINARY);
    }
    fd = _fileno(stderr);
    if (fd >= 0 && !cli_win_handle_is_console(STD_ERROR_HANDLE)) {
        (void) _setmode(fd, _O_BINARY);
    }
}

static void cli_win_write_console_stream(DWORD std_id, opslet_utf8_to_u16_stream_t *st,
                                         const uint8_t *buf, size_t len) {
    HANDLE h = GetStdHandle(std_id);
    size_t off = 0u;
    if (h == NULL || h == INVALID_HANDLE_VALUE || buf == NULL || len == 0u) {
        return;
    }
    while (off < len) {
        uint16_t wbuf[4096];
        size_t consumed = 0u;
        size_t wlen = opslet_utf8_to_u16_feed(st, buf + off, len - off,
                                              &consumed, wbuf, sizeof(wbuf) / sizeof(wbuf[0]));
        if (wlen > 0u) {
            DWORD written = 0u;
            (void) WriteConsoleW(h, (const wchar_t *) wbuf, (DWORD) wlen, &written, NULL);
        }
        if (consumed == 0u && wlen == 0u) {
            break;
        }
        off += consumed;
    }
}

static void cli_win_flush_console_stream(DWORD std_id, opslet_utf8_to_u16_stream_t *st) {
    HANDLE h;
    uint16_t wbuf[8];
    size_t wlen;
    if (!cli_win_handle_is_console(std_id)) {
        return;
    }
    h = GetStdHandle(std_id);
    if (h == NULL || h == INVALID_HANDLE_VALUE) {
        return;
    }
    wlen = opslet_utf8_to_u16_flush(st, wbuf, sizeof(wbuf) / sizeof(wbuf[0]));
    if (wlen > 0u) {
        DWORD written = 0u;
        (void) WriteConsoleW(h, (const wchar_t *) wbuf, (DWORD) wlen, &written, NULL);
    }
}

void cli_stdio_flush(void) {
    fflush(stdout);
    fflush(stderr);
    cli_win_flush_console_stream(STD_OUTPUT_HANDLE, &g_cli_out_u16[0]);
    cli_win_flush_console_stream(STD_ERROR_HANDLE, &g_cli_out_u16[1]);
}

bool cli_stdin_is_tty(void) {
    return cli_win_handle_is_console(STD_INPUT_HANDLE);
}

bool cli_stderr_is_tty(void) {
    return cli_win_handle_is_console(STD_ERROR_HANDLE);
}

static int cli_win_con_in_drain(cli_win_con_in_t *con_in, void *buf, size_t cap) {
    size_t avail;
    size_t take;
    if (con_in->pend_pos >= con_in->pend_len) {
        return 0;
    }
    avail = con_in->pend_len - con_in->pend_pos;
    take = (avail < cap) ? avail : cap;
    memcpy(buf, con_in->utf8_pend + con_in->pend_pos, take);
    con_in->pend_pos += take;
    if (con_in->pend_pos >= con_in->pend_len) {
        con_in->pend_pos = 0u;
        con_in->pend_len = 0u;
    }
    return (int) take;
}

static int cli_win_read_stdin_internal(cli_win_con_in_t *con_in, void *buf, size_t cap,
                                       bool track_main) {
    HANDLE h;
    DWORD cmode = 0;

    if (buf == NULL || cap == 0u) {
        return 0;
    }
    h = GetStdHandle(STD_INPUT_HANDLE);
    if (h == NULL || h == INVALID_HANDLE_VALUE) {
        return 0;
    }

    if (con_in != NULL && GetConsoleMode(h, &cmode) != 0) {
        for (;;) {
            wchar_t wbuf[1025];
            size_t woff = 0u;
            DWORD wread = 0u;
            BOOL ok;
            DWORD err;
            size_t total_w;
            int u8len;

            if (con_in->pend_pos < con_in->pend_len) {
                return cli_win_con_in_drain(con_in, buf, cap);
            }
            if (con_in->eof_latched) {
                return 0;
            }
            if (con_in->high_surrogate != 0u) {
                wbuf[0] = (wchar_t) con_in->high_surrogate;
                woff = 1u;
            }

            SetLastError(0);
            if (track_main) {
                InterlockedExchange(&g_cli_main_stdin_reading, 1);
            }
            if (cli_sigint_pending()) {
                if (track_main) {
                    InterlockedExchange(&g_cli_main_stdin_reading, 0);
                }
                errno = EINTR;
                return -1;
            }
            ok = ReadConsoleW(h, wbuf + woff, 1024u, &wread, NULL);
            err = GetLastError();
            if (track_main) {
                InterlockedExchange(&g_cli_main_stdin_reading, 0);
            }

            if (!ok) {
                if (err == ERROR_OPERATION_ABORTED || cli_sigint_pending()) {
                    int wait_i;
                    for (wait_i = 0; wait_i < 15 && !cli_sigint_pending(); wait_i++) {
                        Sleep(1);
                    }
                    errno = EINTR;
                    return -1;
                }
                if (err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF) {
                    con_in->eof_latched = true;
                    return 0;
                }
                errno = EIO;
                return -1;
            }
            if (wread == 0u && (err == ERROR_OPERATION_ABORTED || cli_sigint_pending())) {
                int wait_i;
                for (wait_i = 0; wait_i < 15 && !cli_sigint_pending(); wait_i++) {
                    Sleep(1);
                }
                errno = EINTR;
                return -1;
            }
            if (wread == 0u) {
                con_in->eof_latched = true;
                if (woff > 0u) {
                    con_in->high_surrogate = 0u;
                    con_in->utf8_pend[0] = 0xEFu;
                    con_in->utf8_pend[1] = 0xBFu;
                    con_in->utf8_pend[2] = 0xBDu;
                    con_in->pend_pos = 0u;
                    con_in->pend_len = 3u;
                    return cli_win_con_in_drain(con_in, buf, cap);
                }
                return 0;
            }

            con_in->high_surrogate = 0u;
            total_w = woff + (size_t) wread;

            /* ReadConsoleW returns literal U+001A for Ctrl-Z instead of 0 chars. */
            if ((cmode & ENABLE_LINE_INPUT) != 0u) {
                size_t k;
                for (k = woff; k < total_w; k++) {
                    if (wbuf[k] == (wchar_t) 0x001Au) {
                        total_w = k;
                        con_in->eof_latched = true;
                        break;
                    }
                }
                if (total_w == 0u) {
                    return 0;
                }
            }

            if (!con_in->eof_latched && total_w > 0u &&
                wbuf[total_w - 1u] >= (wchar_t) 0xD800u &&
                wbuf[total_w - 1u] <= (wchar_t) 0xDBFFu) {
                con_in->high_surrogate = (uint16_t) wbuf[total_w - 1u];
                total_w--;
                if (total_w == 0u) {
                    continue;
                }
            }

            u8len = WideCharToMultiByte(CP_UTF8, 0, wbuf, (int) total_w,
                                        (char *) con_in->utf8_pend,
                                        (int) sizeof(con_in->utf8_pend),
                                        NULL, NULL);
            if (u8len <= 0) {
                continue;
            }
            con_in->pend_pos = 0u;
            con_in->pend_len = (size_t) u8len;
            return cli_win_con_in_drain(con_in, buf, cap);
        }
    }

    {
        DWORD to_read = (cap > CLI_WIN_STDIO_CHUNK) ? (DWORD) CLI_WIN_STDIO_CHUNK : (DWORD) cap;
        DWORD n = 0;
        BOOL ok;
        DWORD err;

        SetLastError(0);
        if (track_main) {
            InterlockedExchange(&g_cli_main_stdin_reading, 1);
        }
        if (cli_sigint_pending()) {
            if (track_main) {
                InterlockedExchange(&g_cli_main_stdin_reading, 0);
            }
            errno = EINTR;
            return -1;
        }
        ok = ReadFile(h, buf, to_read, &n, NULL);
        err = GetLastError();
        if (track_main) {
            InterlockedExchange(&g_cli_main_stdin_reading, 0);
        }

        if (!ok) {
            if (err == ERROR_OPERATION_ABORTED || cli_sigint_pending()) {
                int wait_i;
                for (wait_i = 0; wait_i < 15 && !cli_sigint_pending(); wait_i++) {
                    Sleep(1);
                }
                errno = EINTR;
                return -1;
            }
            if (err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF) {
                return 0;
            }
            errno = EIO;
            return -1;
        }
        if (n == 0 && (err == ERROR_OPERATION_ABORTED || cli_sigint_pending())) {
            int wait_i;
            for (wait_i = 0; wait_i < 15 && !cli_sigint_pending(); wait_i++) {
                Sleep(1);
            }
            errno = EINTR;
            return -1;
        }
        return (int) n;
    }
}

int cli_win_read_stdin_state(cli_win_con_in_t *con_in, void *buf, size_t cap) {
    return cli_win_read_stdin_internal(con_in, buf, cap, false);
}

int cli_read_stdin(void *buf, size_t cap) {
    return cli_win_read_stdin_internal(&g_cli_main_con_in, buf, cap, true);
}

static void cli_write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0u;
    if (fd < 0 || buf == NULL || len == 0u) {
        return;
    }
    while (off < len) {
        unsigned int chunk = (len - off > CLI_WIN_STDIO_CHUNK)
                                 ? (unsigned int) CLI_WIN_STDIO_CHUNK
                                 : (unsigned int) (len - off);
        int n = _write(fd, buf + off, chunk);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        off += (size_t) n;
    }
}

void cli_write_stdout(const uint8_t *buf, size_t len) {
    if (buf == NULL || len == 0u) {
        return;
    }
    fflush(stdout);
    if (cli_win_handle_is_console(STD_OUTPUT_HANDLE)) {
        cli_win_write_console_stream(STD_OUTPUT_HANDLE, &g_cli_out_u16[0], buf, len);
    } else {
        cli_write_all_fd(_fileno(stdout), buf, len);
    }
}

void cli_write_stderr(const uint8_t *buf, size_t len) {
    if (buf == NULL || len == 0u) {
        return;
    }
    fflush(stderr);
    if (cli_win_handle_is_console(STD_ERROR_HANDLE)) {
        cli_win_write_console_stream(STD_ERROR_HANDLE, &g_cli_out_u16[1], buf, len);
    } else {
        cli_write_all_fd(_fileno(stderr), buf, len);
    }
}

bool cli_sigint_pending(void) {
    return InterlockedCompareExchange(&g_cli_sigint, 0, 0) != 0;
}

void cli_sigint_clear(void) {
    InterlockedExchange(&g_cli_sigint, 0);
}
#else
static volatile sig_atomic_t g_cli_sigint = 0;

static void cli_sigint_handler(int sig) {
    (void) sig;
    g_cli_sigint = 1;
}

void cli_install_signal_handlers(void) {
    struct sigaction sa;
    struct sigaction ign;

    memset(&ign, 0, sizeof(ign));
    ign.sa_handler = SIG_IGN;
    sigemptyset(&ign.sa_mask);
    (void) sigaction(SIGPIPE, &ign, NULL);

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = cli_sigint_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* No SA_RESTART so blocking reads return EINTR promptly */
    (void) sigaction(SIGINT, &sa, NULL);
}

void cli_stdio_init(void) {
}

void cli_stdio_flush(void) {
    fflush(stdout);
    fflush(stderr);
}

bool cli_stdin_is_tty(void) {
    return isatty(STDIN_FILENO) != 0;
}

bool cli_stderr_is_tty(void) {
    return isatty(STDERR_FILENO) != 0;
}

int cli_read_stdin(void *buf, size_t cap) {
    ssize_t n;
    size_t to_read = (cap > (size_t) INT_MAX) ? (size_t) INT_MAX : cap;
    if (buf == NULL || to_read == 0u) {
        return 0;
    }
    n = read(STDIN_FILENO, buf, to_read);
    if (n < 0) {
        return -1;
    }
    return (int) n;
}

static void cli_write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0u;
    if (fd < 0 || buf == NULL || len == 0u) {
        return;
    }
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        off += (size_t) n;
    }
}

void cli_write_stdout(const uint8_t *buf, size_t len) {
    cli_write_all_fd(STDOUT_FILENO, buf, len);
}

void cli_write_stderr(const uint8_t *buf, size_t len) {
    cli_write_all_fd(STDERR_FILENO, buf, len);
}

bool cli_sigint_pending(void) {
    return g_cli_sigint != 0;
}

void cli_sigint_clear(void) {
    g_cli_sigint = 0;
}
#endif

void cli_fputs_stdout(const char *s) {
    if (s != NULL && s[0] != '\0') {
        cli_write_stdout((const uint8_t *) s, strlen(s));
    }
}

void cli_fputs_stderr(const char *s) {
    if (s != NULL && s[0] != '\0') {
        cli_write_stderr((const uint8_t *) s, strlen(s));
    }
}

CLI_PRINTF_ATTR(2, 0)
static void cli_vprintf_common(bool to_stderr, const char *fmt, va_list ap) {
    char stack_buf[1024];
    va_list ap2;
    int n;

    if (fmt == NULL) {
        return;
    }
    va_copy(ap2, ap);
    n = opslet_vsnprintf(stack_buf, sizeof(stack_buf), fmt, ap);
    if (n < 0) {
        va_end(ap2);
        return;
    }
    if ((size_t) n < sizeof(stack_buf)) {
        va_end(ap2);
        if (to_stderr) {
            cli_write_stderr((const uint8_t *) stack_buf, (size_t) n);
        } else {
            cli_write_stdout((const uint8_t *) stack_buf, (size_t) n);
        }
        return;
    }
    {
        size_t cap = (size_t) n + 1u;
        char *heap_buf = (char *) malloc(cap);
        if (heap_buf != NULL) {
            int n2 = opslet_vsnprintf(heap_buf, cap, fmt, ap2);
            if (n2 > 0) {
                size_t wlen = ((size_t) n2 < cap) ? (size_t) n2 : (cap - 1u);
                if (to_stderr) {
                    cli_write_stderr((const uint8_t *) heap_buf, wlen);
                } else {
                    cli_write_stdout((const uint8_t *) heap_buf, wlen);
                }
            }
            free(heap_buf);
        }
    }
    va_end(ap2);
}

void cli_printf_stdout(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    cli_vprintf_common(false, fmt, ap);
    va_end(ap);
}

void cli_printf_stderr(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    cli_vprintf_common(true, fmt, ap);
    va_end(ap);
}

/* =========================================================================
 * Cross-platform non-blocking stdin pump (POSIX poll / Win32 reader thread)
 * ========================================================================= */

#ifdef _WIN32
#define CLI_WIN_STDIN_BUF_CAP 65536u

typedef struct cli_win_stdin_state {
    pal_mutex_t *mu;
    pal_cond_t  *not_full;
    HANDLE       data_ev;
    uint8_t      ring[CLI_WIN_STDIN_BUF_CAP];
    size_t       head;
    size_t       len;
    bool         eof;
    bool         stopping;
    bool         worker_done;
    bool         caller_gone;
} win_stdin_state_t;

static void win_stdin_state_free(win_stdin_state_t *st) {
    if (st == NULL) {
        return;
    }
    if (st->data_ev != NULL) {
        CloseHandle(st->data_ev);
    }
    pal_cond_destroy(st->not_full);
    pal_mutex_destroy(st->mu);
    free(st);
}

static unsigned __stdcall win_stdin_reader_entry(void *arg) {
    win_stdin_state_t *st = (win_stdin_state_t *) arg;
    cli_win_con_in_t con_in;
    uint8_t tmp[16384];
    bool should_free = false;
    bool reached_eof = false;

    memset(&con_in, 0, sizeof(con_in));
    for (;;) {
        int n;
        size_t off = 0u;
        bool stopping = false;

        pal_mutex_lock(st->mu);
        stopping = st->stopping;
        pal_mutex_unlock(st->mu);
        if (stopping || cli_sigint_pending()) {
            break;
        }

        n = cli_win_read_stdin_state(&con_in, tmp, sizeof(tmp));
        if (n <= 0) {
            if (n == 0 && !cli_sigint_pending()) {
                reached_eof = true;
            }
            break;
        }

        pal_mutex_lock(st->mu);
        while (off < (size_t) n && !st->stopping) {
            while (!st->stopping && st->len >= CLI_WIN_STDIN_BUF_CAP) {
                pal_cond_wait(st->not_full, st->mu);
            }
            if (st->stopping) {
                break;
            }
            {
                size_t avail = CLI_WIN_STDIN_BUF_CAP - st->len;
                size_t take = ((size_t) n - off < avail) ? ((size_t) n - off) : avail;
                size_t tail = (st->head + st->len) % CLI_WIN_STDIN_BUF_CAP;
                size_t first = CLI_WIN_STDIN_BUF_CAP - tail;
                if (first > take) {
                    first = take;
                }
                memcpy(st->ring + tail, tmp + off, first);
                if (take > first) {
                    memcpy(st->ring, tmp + off + first, take - first);
                }
                st->len += take;
                off += take;
                (void) SetEvent(st->data_ev);
            }
        }
        pal_mutex_unlock(st->mu);
    }

    pal_mutex_lock(st->mu);
    if (reached_eof && !st->stopping) {
        st->eof = true;
    }
    st->worker_done = true;
    should_free = st->caller_gone;
    (void) SetEvent(st->data_ev);
    pal_mutex_unlock(st->mu);

    if (should_free) {
        win_stdin_state_free(st);
    }
    return 0u;
}

void cli_stdin_pump_init(cli_stdin_pump_t *p) {
    memset(p, 0, sizeof(*p));
}

int cli_stdin_pump_start(cli_stdin_pump_t *p, bool enable) {
    win_stdin_state_t *st;
    uintptr_t th;

    if (p == NULL || !enable || p->active) {
        return 0;
    }
    st = (win_stdin_state_t *) calloc(1u, sizeof(*st));
    if (st == NULL) {
        return -1;
    }
    if (pal_mutex_init(&st->mu) != 0) {
        free(st);
        return -1;
    }
    if (pal_cond_init(&st->not_full) != 0) {
        pal_mutex_destroy(st->mu);
        free(st);
        return -1;
    }
    st->data_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (st->data_ev == NULL) {
        pal_cond_destroy(st->not_full);
        pal_mutex_destroy(st->mu);
        free(st);
        return -1;
    }
    th = _beginthreadex(NULL, 0u, win_stdin_reader_entry, st, 0u, NULL);
    if (th == 0u) {
        win_stdin_state_free(st);
        return -1;
    }
    p->st = st;
    p->thread = (HANDLE) th;
    p->active = true;
    return 0;
}

/* Returns >0 bytes read, 0 on EOF, -1 if no data currently available */
int cli_stdin_pump_try_read(cli_stdin_pump_t *p, uint8_t *buf, size_t cap) {
    win_stdin_state_t *st;
    int rc = -1;

    if (buf == NULL || cap == 0u) {
        return -1;
    }
    if (p == NULL || !p->active || p->st == NULL) {
        return 0;
    }
    st = p->st;
    pal_mutex_lock(st->mu);
    if (st->len > 0u) {
        size_t take = (st->len < cap) ? st->len : cap;
        size_t first = CLI_WIN_STDIN_BUF_CAP - st->head;
        if (first > take) {
            first = take;
        }
        memcpy(buf, st->ring + st->head, first);
        if (take > first) {
            memcpy(buf + first, st->ring, take - first);
        }
        st->head = (st->head + take) % CLI_WIN_STDIN_BUF_CAP;
        st->len -= take;
        if (st->len == 0u && !st->eof) {
            (void) ResetEvent(st->data_ev);
        }
        pal_cond_signal(st->not_full);
        rc = (int) take;
    } else if (st->eof) {
        rc = 0;
    }
    pal_mutex_unlock(st->mu);
    return rc;
}

void cli_stdin_pump_wait(cli_stdin_pump_t *p, uint32_t wait_ms) {
    if (p != NULL && p->active && p->st != NULL && p->st->data_ev != NULL) {
        (void) WaitForSingleObject(p->st->data_ev, (DWORD) wait_ms);
    } else if (wait_ms > 0u) {
        Sleep((DWORD) wait_ms);
    }
}

void cli_stdin_pump_stop(cli_stdin_pump_t *p) {
    win_stdin_state_t *st;
    bool done;

    if (p == NULL || !p->active) {
        return;
    }
    st = p->st;
    p->active = false;
    p->st = NULL;

    pal_mutex_lock(st->mu);
    st->stopping = true;
    pal_cond_broadcast(st->not_full);
    pal_mutex_unlock(st->mu);

    if (p->thread != NULL) {
        /* Retry CancelSynchronousIo in short steps to close the window where
         * the reader thread has not yet entered ReadFile(). */
        int attempt;
        for (attempt = 0; attempt < 20; attempt++) {
            (void) CancelSynchronousIo(p->thread);
            if (WaitForSingleObject(p->thread, 10) == WAIT_OBJECT_0) {
                break;
            }
        }
        CloseHandle(p->thread);
        p->thread = NULL;
    }

    pal_mutex_lock(st->mu);
    st->caller_gone = true;
    done = st->worker_done;
    pal_mutex_unlock(st->mu);

    if (done) {
        win_stdin_state_free(st);
    }
}
#else
void cli_stdin_pump_init(cli_stdin_pump_t *p) {
    p->active = false;
}

int cli_stdin_pump_start(cli_stdin_pump_t *p, bool enable) {
    p->active = enable;
    return 0;
}

/* Returns >0 bytes read, 0 on EOF, -1 if no data currently available */
int cli_stdin_pump_try_read(cli_stdin_pump_t *p, uint8_t *buf, size_t cap) {
    struct pollfd pfd;
    if (buf == NULL || cap == 0u) {
        return -1;
    }
    if (p == NULL || !p->active) {
        return 0;
    }
    pfd.fd = STDIN_FILENO;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if (poll(&pfd, 1, 0) <= 0 ||
        (pfd.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) == 0) {
        return -1;
    }
    if ((pfd.revents & POLLNVAL) != 0) {
        return 0;
    }
    {
        ssize_t n = read(STDIN_FILENO, buf, cap);
        if (n > 0) {
            return (int) n;
        }
        if (n < 0 && errno == EINTR) {
            return -1;
        }
        return 0;
    }
}

void cli_stdin_pump_wait(cli_stdin_pump_t *p, uint32_t wait_ms) {
    struct pollfd pfd;
    (void) p;
    pfd.fd = STDIN_FILENO;
    pfd.events = POLLIN;
    pfd.revents = 0;
    (void) poll(&pfd, 1, (int) wait_ms);
}

void cli_stdin_pump_stop(cli_stdin_pump_t *p) {
    if (p != NULL) {
        p->active = false;
    }
}
#endif

