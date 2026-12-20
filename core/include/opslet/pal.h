/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_PAL_H
#define OPSLET_PAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 1. System and node information */
typedef struct {
    char hostname[64];
    char os[16];   /* "linux" | "windows" | ... */
    char arch[16]; /* "amd64" | "mipsle" | "arm64" | ... */
} pal_sysinfo_t;

int pal_get_sysinfo(pal_sysinfo_t *out);
uint64_t pal_time_ms(void);      /* Monotonic clock in milliseconds */
uint64_t pal_wall_time_ms(void); /* Unix epoch wall clock in milliseconds */
int pal_random_bytes(void *buf, size_t len); /* Cryptographically secure random bytes */
unsigned long pal_getpid(void);
int pal_getcwd(char *buf, size_t cap);
int pal_temp_dir(char *buf, size_t cap);

/* Process startup UTF-8 arguments & environment helpers.
 * On POSIX, pal_args_utf8_init() passes in_argc/in_argv through with zero allocation.
 * On Windows, parses GetCommandLineW() into UTF-8 (no SHELL32.dll dependency).
 * pal_getenv_utf8() returns 1 if non-empty and copied, 0 if unset/empty,
 * -2 if truncated (exceeds out_cap), or -1 on invalid arguments/error. */
int pal_args_utf8_init(int in_argc, char **in_argv, int *out_argc, char ***out_argv);
void pal_args_utf8_free(int argc, char **argv);
int pal_getenv_utf8(const char *name, char *out_buf, size_t out_cap);

/* 2. Threads and synchronization primitives */
typedef struct pal_mutex pal_mutex_t;
typedef struct pal_cond pal_cond_t;
typedef struct pal_thread pal_thread_t;
typedef void (*pal_thread_fn)(void *arg);

int pal_mutex_init(pal_mutex_t **m);
void pal_mutex_lock(pal_mutex_t *m);
void pal_mutex_unlock(pal_mutex_t *m);
void pal_mutex_destroy(pal_mutex_t *m);
int pal_cond_init(pal_cond_t **c);
void pal_cond_destroy(pal_cond_t *c);
void pal_cond_wait(pal_cond_t *c, pal_mutex_t *m);
void pal_cond_signal(pal_cond_t *c);
void pal_cond_broadcast(pal_cond_t *c);
int pal_thread_create(pal_thread_t **t, pal_thread_fn fn, void *arg);
int pal_thread_join(pal_thread_t *t);

/* 3. Child process group/tree and pipes */
typedef struct pal_proc pal_proc_t;
typedef struct {
    const char *cmd;          /* Command string (Windows cmd.exe /C only supports single-line commands) */
    const char *shell;        /* Optional shell path (POSIX default: "/bin/sh", Windows default: "cmd.exe") */
    const char *cwd;          /* Optional working directory */
    const char *const *envp;  /* Optional NULL-terminated "KEY=VAL" overlay array */
} pal_spawn_opts_t;

/* Spawn child process; caller owns *proc and must release via pal_proc_destroy(). */
int pal_proc_spawn(pal_proc_t **proc, const pal_spawn_opts_t *opts);
/* Write all len bytes to child stdin; returns bytes written or -1 on broken pipe/error. */
int pal_proc_write_stdin(pal_proc_t *proc, const void *buf, size_t len);
void pal_proc_close_stdin(pal_proc_t *proc);
#define PAL_READ_TIMEOUT (-2)

/* Blocking read from stdout (stream=1) or stderr (stream=2); returns >0 bytes, 0 on EOF, <0 on error */
int pal_proc_read_output(pal_proc_t *proc, int stream, void *buf, size_t cap);
/* Timed read from stdout (stream=1) or stderr (stream=2); timeout_ms < 0 blocks indefinitely.
 * Returns >0 bytes, 0 on EOF, PAL_READ_TIMEOUT (-2) on timeout, or -1 on error. */
int pal_proc_read_output_timeout(pal_proc_t *proc, int stream,
                                 void *buf, size_t cap, int timeout_ms);
/* Force-kill the entire process group / process tree (safe concurrently with wait/write) */
int pal_proc_kill_tree(pal_proc_t *proc);
/* Wait for child exit and populate *exit_code (idempotent across repeated calls) */
int pal_proc_wait(pal_proc_t *proc, int *exit_code);
/* Close remaining pipes, kill/reap if still running, and free *proc */
void pal_proc_destroy(pal_proc_t *proc);

/* 4. Filesystem and path helpers */
#define PAL_PUBLISH_OK     0
#define PAL_PUBLISH_ERR    (-1)
#define PAL_PUBLISH_EXISTS (-2)

typedef struct {
    bool     is_reg;
    bool     is_dir;
    bool     is_link;
    uint64_t size;
    uint32_t mode;
    uint64_t mtime_ms;
} pal_stat_t;

/* Atomically publish tmp_path to final_path; sets errno on PAL_PUBLISH_ERR. */
int pal_file_atomic_rename(const char *tmp_path, const char *final_path);
int pal_file_atomic_publish(const char *tmp_path, const char *final_path, bool overwrite);
int pal_file_remove(const char *path);
int pal_file_chmod(const char *path, uint32_t mode);
int pal_file_seek(FILE *fp, uint64_t offset);
int pal_file_truncate(FILE *fp, uint64_t size);
int pal_file_stat_fp(FILE *fp, uint64_t *out_size, uint64_t *out_mtime_ms);
int pal_path_stat(const char *path, bool follow_links, pal_stat_t *out);
int pal_path_realpath(const char *path, char *out, size_t out_cap);
FILE *pal_file_open_excl(const char *path);
FILE *pal_file_open_rw_existing(const char *path);
/* Open an existing regular file for binary reading without blocking on FIFOs.
 * When follow_links is false, rejects a final symlink/reparse link with ELOOP. */
FILE *pal_file_open_read_reg(const char *path, bool follow_links,
                             uint64_t *out_size, uint32_t *out_mode);
FILE *pal_file_open_read_reg_ex(const char *path, bool follow_links,
                                uint64_t *out_size, uint32_t *out_mode,
                                uint64_t *out_mtime_ms);

#ifdef __cplusplus
}
#endif

#endif /* OPSLET_PAL_H */
