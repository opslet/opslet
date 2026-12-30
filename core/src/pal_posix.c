/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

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

#include "opslet/fmt.h"
#include "opslet/pal.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if defined(__linux__)
#include <sys/syscall.h>
#endif
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

extern char **environ;

static pthread_once_t g_sigpipe_once = PTHREAD_ONCE_INIT;

/* PAL_POSIX: POSIX implementation of system info, clocks, CSPRNG, threads,
 * and process-group child management. */

/* Ensure SIGPIPE is ignored once process-wide when still at SIG_DFL so broken
 * child stdin pipes return EPIPE instead of killing the daemon. */
static void pal_ignore_sigpipe_init(void) {
    struct sigaction old_sa;
    struct sigaction ign_sa;

    if (sigaction(SIGPIPE, NULL, &old_sa) == 0 && old_sa.sa_handler == SIG_DFL) {
        memset(&ign_sa, 0, sizeof(ign_sa));
        ign_sa.sa_handler = SIG_IGN;
        sigemptyset(&ign_sa.sa_mask);
        (void) sigaction(SIGPIPE, &ign_sa, NULL);
    }
}

static void pal_ensure_sigpipe_ignored(void) {
    (void) pthread_once(&g_sigpipe_once, pal_ignore_sigpipe_init);
}

struct pal_mutex {
    pthread_mutex_t mu;
};

struct pal_cond {
    pthread_cond_t cv;
};

struct pal_thread {
    pthread_t tid;
    pal_thread_fn fn;
    void *arg;
};

struct pal_proc {
    pid_t pid;  /* Also PGID because child calls setsid(); reset to -1 once reaped */
    int stdin_fd;
    int stdout_fd;
    int stderr_fd;
    int exited;
    int reaped;
    int killed;
    int stdin_closing;
    int exit_code;
    pthread_mutex_t state_lock; /* Leaf lock: protects pid/exited/reaped/killed/stdin_closing/exit_code/stdout_fd/stderr_fd */
    pthread_mutex_t stdin_lock; /* Outer/leaf lock (stdin_lock -> state_lock): serializes stdin writes and close */
    pthread_mutex_t wait_lock;  /* Outer lock (wait_lock -> state_lock): serializes pal_proc_wait */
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

static const char *pal_detect_os(void) {
#if defined(__linux__)
    return "linux";
#elif defined(__APPLE__)
    return "darwin";
#elif defined(__FreeBSD__)
    return "freebsd";
#else
    return "posix";
#endif
}

static const char *pal_detect_arch(void) {
#if defined(__x86_64__) || defined(__amd64__)
    return "amd64";
#elif defined(__i386__)
    return "386";
#elif defined(__aarch64__)
    return "arm64";
#elif defined(__arm__)
#if defined(__ARM_ARCH) && (__ARM_ARCH >= 7)
    return "armv7";
#else
    return "arm";
#endif
#elif defined(__mips__)
#if defined(__mips64)
#if defined(__MIPSEL__) || defined(_MIPSEL) || \
    (defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    return "mips64le";
#else
    return "mips64";
#endif
#else
#if defined(__MIPSEL__) || defined(_MIPSEL) || \
    (defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    return "mipsle";
#else
    return "mips";
#endif
#endif
#elif defined(__riscv)
#if defined(__riscv_xlen) && (__riscv_xlen == 64)
    return "riscv64";
#else
    return "riscv32";
#endif
#else
    return "unknown";
#endif
}

int pal_get_sysinfo(pal_sysinfo_t *out) {
    char host[256];

    if (out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    memset(host, 0, sizeof(host));

    if (gethostname(host, sizeof(host) - 1) == 0 && host[0] != '\0') {
        pal_copy_str(out->hostname, sizeof(out->hostname), host);
    } else {
        pal_copy_str(out->hostname, sizeof(out->hostname), "unknown");
    }
    pal_copy_str(out->os, sizeof(out->os), pal_detect_os());
    pal_copy_str(out->arch, sizeof(out->arch), pal_detect_arch());
    return 0;
}

uint64_t pal_time_ms(void) {
    struct timespec ts;
#if defined(CLOCK_MONOTONIC)
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t) ts.tv_sec * 1000ULL + (uint64_t) (ts.tv_nsec / 1000000L);
    }
#endif
    return pal_wall_time_ms();
}

uint64_t pal_wall_time_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0 || ts.tv_sec < 0) {
        return 0;
    }
    return (uint64_t) ts.tv_sec * 1000ULL + (uint64_t) (ts.tv_nsec / 1000000L);
}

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

unsigned long pal_getpid(void) {
    return (unsigned long) getpid();
}

int pal_getcwd(char *buf, size_t cap) {
    if (buf == NULL || cap == 0u) {
        errno = EINVAL;
        return -1;
    }
    if (getcwd(buf, cap) == NULL) {
        buf[0] = '\0';
        return -1;
    }
    return 0;
}

int pal_temp_dir(char *buf, size_t cap) {
    const char *dir;
    size_t len;

    if (buf == NULL || cap == 0u) {
        errno = EINVAL;
        return -1;
    }
    dir = getenv("TMPDIR");
    if (dir == NULL || dir[0] == '\0') {
        dir = "/tmp";
    }
    len = strlen(dir);
    while (len > 1u && dir[len - 1u] == '/') {
        len--;
    }
    if (len >= cap) {
        buf[0] = '\0';
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(buf, dir, len);
    buf[len] = '\0';
    return 0;
}

int pal_args_utf8_init(int in_argc, char **in_argv, int *out_argc, char ***out_argv) {
    if (out_argc == NULL || out_argv == NULL) {
        return -1;
    }
    *out_argc = in_argc;
    *out_argv = in_argv;
    return 0;
}

void pal_args_utf8_free(int argc, char **argv) {
    (void) argc;
    (void) argv;
}

int pal_getenv_utf8(const char *name, char *out_buf, size_t out_cap) {
    const char *val;
    size_t len;

    if (name == NULL || name[0] == '\0' || out_buf == NULL || out_cap == 0u) {
        return -1;
    }
    out_buf[0] = '\0';
    val = getenv(name);
    if (val == NULL || val[0] == '\0') {
        return 0;
    }
    len = strlen(val);
    if (len >= out_cap) {
        size_t copy = out_cap - 1u;
        /* Avoid splitting a UTF-8 sequence when writing the truncated prefix. */
        while (copy > 0u && (((unsigned char) val[copy]) & 0xC0u) == 0x80u) {
            copy--;
        }
        if (copy > 0u) {
            memcpy(out_buf, val, copy);
        }
        out_buf[copy] = '\0';
        return -2;
    }
    memcpy(out_buf, val, len + 1u);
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
    if (pthread_mutex_init(&obj->mu, NULL) != 0) {
        free(obj);
        return -1;
    }
    *m = obj;
    return 0;
}

void pal_mutex_lock(pal_mutex_t *m) {
    if (m != NULL) {
        (void) pthread_mutex_lock(&m->mu);
    }
}

void pal_mutex_unlock(pal_mutex_t *m) {
    if (m != NULL) {
        (void) pthread_mutex_unlock(&m->mu);
    }
}

void pal_mutex_destroy(pal_mutex_t *m) {
    if (m != NULL) {
        (void) pthread_mutex_destroy(&m->mu);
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
    if (pthread_cond_init(&obj->cv, NULL) != 0) {
        free(obj);
        return -1;
    }
    *c = obj;
    return 0;
}

void pal_cond_destroy(pal_cond_t *c) {
    if (c != NULL) {
        (void) pthread_cond_destroy(&c->cv);
        free(c);
    }
}

void pal_cond_wait(pal_cond_t *c, pal_mutex_t *m) {
    if (c != NULL && m != NULL) {
        (void) pthread_cond_wait(&c->cv, &m->mu);
    }
}

void pal_cond_signal(pal_cond_t *c) {
    if (c != NULL) {
        (void) pthread_cond_signal(&c->cv);
    }
}

void pal_cond_broadcast(pal_cond_t *c) {
    if (c != NULL) {
        (void) pthread_cond_broadcast(&c->cv);
    }
}

static void *pal_thread_trampoline(void *arg) {
    pal_thread_t *t = (pal_thread_t *) arg;
    if (t != NULL && t->fn != NULL) {
        t->fn(t->arg);
    }
    return NULL;
}

int pal_thread_create(pal_thread_t **t, pal_thread_fn fn, void *arg) {
    pal_thread_t *obj;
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
    if (pthread_create(&obj->tid, NULL, pal_thread_trampoline, obj) != 0) {
        free(obj);
        return -1;
    }
    *t = obj;
    return 0;
}

int pal_thread_join(pal_thread_t *t) {
    int rc;
    if (t == NULL) {
        return -1;
    }
    rc = pthread_join(t->tid, NULL);
    free(t);
    return rc == 0 ? 0 : -1;
}

static int pal_set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}

static int pal_make_pipe_cloexec(int fds[2]) {
#if defined(__linux__) && defined(O_CLOEXEC)
    if (pipe2(fds, O_CLOEXEC) == 0) {
        return 0;
    }
    if (errno != ENOSYS) {
        fds[0] = -1;
        fds[1] = -1;
        return -1;
    }
#endif
    if (pipe(fds) != 0) {
        fds[0] = -1;
        fds[1] = -1;
        return -1;
    }
    if (pal_set_cloexec(fds[0]) != 0 || pal_set_cloexec(fds[1]) != 0) {
        close(fds[0]);
        close(fds[1]);
        fds[0] = -1;
        fds[1] = -1;
        return -1;
    }
    return 0;
}

static void pal_close_fd(int *fd) {
    if (fd != NULL && *fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

static int pal_dup_std_fd(int src_fd, int target_fd) {
    if (src_fd == target_fd) {
        /* Clear FD_CLOEXEC so the child inherits this standard descriptor */
        int flags = fcntl(target_fd, F_GETFD);
        if (flags < 0) {
            return -1;
        }
        if ((flags & FD_CLOEXEC) != 0) {
            if (fcntl(target_fd, F_SETFD, flags & ~FD_CLOEXEC) != 0) {
                return -1;
            }
        }
        return 0;
    }
    while (dup2(src_fd, target_fd) < 0) {
        if (errno != EINTR) {
            return -1;
        }
    }
    return 0;
}

static void pal_reset_child_signals(void) {
    static const int sigs[] = {
        SIGPIPE, SIGINT, SIGTERM, SIGQUIT, SIGHUP, SIGCHLD
    };
    struct sigaction dfl_sa;
    sigset_t empty_mask;
    size_t i;

    sigemptyset(&empty_mask);
    (void) sigprocmask(SIG_SETMASK, &empty_mask, NULL);

    memset(&dfl_sa, 0, sizeof(dfl_sa));
    dfl_sa.sa_handler = SIG_DFL;
    sigemptyset(&dfl_sa.sa_mask);
    for (i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
        (void) sigaction(sigs[i], &dfl_sa, NULL);
    }
}

/* Relocate a pipe FD out of {0,1,2} before dup2() wiring so redirecting
 * standard descriptors never overwrites another still-needed pipe endpoint. */
static int pal_relocate_fd_above_std(int *fd) {
    int nfd;
    if (fd == NULL || *fd < 0 || *fd > 2) {
        return 0;
    }
#if defined(F_DUPFD_CLOEXEC)
    nfd = fcntl(*fd, F_DUPFD_CLOEXEC, 3);
#else
    nfd = fcntl(*fd, F_DUPFD, 3);
    if (nfd >= 0 && pal_set_cloexec(nfd) != 0) {
        close(nfd);
        return -1;
    }
#endif
    if (nfd < 0) {
        return -1;
    }
    close(*fd);
    *fd = nfd;
    return 0;
}

#if defined(__linux__) && defined(SYS_getdents64)
/* Async-signal-safe Linux /proc/self/fd walk using raw getdents64 (no heap alloc). */
static int pal_close_fds_via_proc(int keep_fd) {
    int dir_fd;
    unsigned char buf[1024];
    int oflags = O_RDONLY;
#ifdef O_DIRECTORY
    oflags |= O_DIRECTORY;
#endif
#ifdef O_CLOEXEC
    oflags |= O_CLOEXEC;
#endif
    dir_fd = open("/proc/self/fd", oflags);
    if (dir_fd < 0) {
        return -1;
    }
    for (;;) {
        long nread = syscall(SYS_getdents64, dir_fd, buf, sizeof(buf));
        long pos = 0;
        if (nread < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(dir_fd);
            return -1;
        }
        if (nread == 0) {
            break;
        }
        while (pos + 19 <= nread) {
            unsigned short reclen = 0;
            const char *name;
            size_t max_name;
            int fd = 0;
            int valid = 1;
            size_t i;

            memcpy(&reclen, buf + pos + 16, sizeof(reclen));
            if (reclen < 20 || pos + (long) reclen > nread) {
                close(dir_fd);
                return -1;
            }
            name = (const char *) (buf + pos + 19);
            max_name = (size_t) reclen - 19u;
            if (name[0] < '0' || name[0] > '9') {
                valid = 0;
            }
            for (i = 0u; valid && i < max_name && name[i] != '\0'; i++) {
                if (name[i] < '0' || name[i] > '9' || fd > (INT_MAX - 9) / 10) {
                    valid = 0;
                    break;
                }
                fd = fd * 10 + (name[i] - '0');
            }
            if (valid && i < max_name && fd >= 3 && fd != keep_fd && fd != dir_fd) {
                (void) close(fd);
            }
            pos += (long) reclen;
        }
    }
    close(dir_fd);
    return 0;
}
#endif

/* Close all inherited FDs >= 3 except keep_fd (sync_pipe[1]), using Linux
 * close_range(2) when available, then /proc/self/fd, then bounded scan. */
static void pal_close_inherited_fds(int keep_fd, long max_open_fd) {
#if defined(__linux__) && defined(SYS_close_range)
    if (keep_fd > 3) {
        long r1 = syscall(SYS_close_range, 3UL, (unsigned long) (keep_fd - 1), 0UL);
        long r2 = syscall(SYS_close_range, (unsigned long) (keep_fd + 1), (unsigned long) (~0U), 0UL);
        if (r1 == 0 && r2 == 0) {
            return;
        }
    } else if (keep_fd == 3) {
        if (syscall(SYS_close_range, 4UL, (unsigned long) (~0U), 0UL) == 0) {
            return;
        }
    } else {
        if (syscall(SYS_close_range, 3UL, (unsigned long) (~0U), 0UL) == 0) {
            return;
        }
    }
#endif
#if defined(__linux__) && defined(SYS_getdents64)
    if (pal_close_fds_via_proc(keep_fd) == 0) {
        return;
    }
#endif
    {
        long limit = (max_open_fd < 0 || max_open_fd > 65536) ? 65536 : max_open_fd;
        int fd;
        for (fd = 3; fd < (int) limit; fd++) {
            if (fd != keep_fd) {
                (void) close(fd);
            }
        }
    }
}

static int pal_is_executable_file(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) {
        return 0;
    }
    return S_ISREG(st.st_mode) && access(path, X_OK) == 0;
}

static int pal_resolve_shell(const char *shell, char *out, size_t out_cap) {
    const char *path_env;
    const char *seg;

    if (shell == NULL || shell[0] == '\0') {
        shell = "/bin/sh";
    }
    if (strchr(shell, '/') != NULL) {
        if (strlen(shell) >= out_cap) {
            return -1;
        }
        pal_copy_str(out, out_cap, shell);
        return 0;
    }

    path_env = getenv("PATH");
    if (path_env == NULL || path_env[0] == '\0') {
        path_env = "/bin:/usr/bin";
    }

    seg = path_env;
    while (*seg != '\0') {
        const char *colon = strchr(seg, ':');
        size_t dir_len = (colon != NULL) ? (size_t) (colon - seg) : strlen(seg);
        size_t sh_len = strlen(shell);

        if (dir_len == 0) {
            if (2 + sh_len < out_cap) {
                memcpy(out, "./", 2);
                memcpy(out + 2, shell, sh_len + 1);
                if (pal_is_executable_file(out)) {
                    return 0;
                }
            }
        } else if (dir_len + 1 + sh_len < out_cap) {
            memcpy(out, seg, dir_len);
            out[dir_len] = '/';
            memcpy(out + dir_len + 1, shell, sh_len + 1);
            if (pal_is_executable_file(out)) {
                return 0;
            }
        }

        if (colon == NULL) {
            break;
        }
        seg = colon + 1;
    }

    return -1;
}

/* Build merged environment array in parent before fork() to stay async-signal-safe */
static char **pal_build_merged_env(const char *const *overlay) {
    size_t base_count = 0;
    size_t extra_count = 0;
    size_t out_count = 0;
    size_t i;
    char **merged;

    if (overlay == NULL) {
        return NULL;
    }

    if (environ != NULL) {
        while (environ[base_count] != NULL) {
            base_count++;
        }
    }
    while (overlay[extra_count] != NULL) {
        extra_count++;
    }

    merged = (char **) calloc(base_count + extra_count + 1, sizeof(char *));
    if (merged == NULL) {
        return NULL;
    }

    for (i = 0; i < base_count; i++) {
        merged[out_count++] = environ[i];
    }

    for (i = 0; i < extra_count; i++) {
        const char *entry = overlay[i];
        const char *eq = strchr(entry, '=');
        size_t key_len;
        size_t j;
        int replaced = 0;

        if (eq == NULL || eq == entry) {
            continue;
        }
        key_len = (size_t) (eq - entry) + 1; /* Include '=' */

        for (j = 0; j < out_count; j++) {
            if (strncmp(merged[j], entry, key_len) == 0) {
                merged[j] = (char *) entry;
                replaced = 1;
                break;
            }
        }
        if (!replaced) {
            merged[out_count++] = (char *) entry;
        }
    }

    merged[out_count] = NULL;
    return merged;
}

static void pal_write_all_errno(int fd, int err_val) {
    const unsigned char *p = (const unsigned char *) &err_val;
    size_t rem = sizeof(err_val);
    while (rem > 0) {
        ssize_t n = write(fd, p, rem);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        p += (size_t) n;
        rem -= (size_t) n;
    }
}

/* Spawn a shell command in its own session/process group (setsid).
 * Uses a CLOEXEC sync_pipe to report child pre-exec failures (setsid/chdir/
 * execve) back to the parent synchronously without racing stdio pipes. */
int pal_proc_spawn(pal_proc_t **proc, const pal_spawn_opts_t *opts) {
    int in_pipe[2] = {-1, -1};
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    int sync_pipe[2] = {-1, -1};
    char shell_path[PATH_MAX];
    char **merged_env = NULL;
    pal_proc_t *p = NULL;
    pid_t pid;
    int child_err = 0;
    size_t err_read = 0;
    long max_open_fd;

    if (proc == NULL || opts == NULL) {
        return -1;
    }
    *proc = NULL;
    if (opts->cmd == NULL || opts->cmd[0] == '\0') {
        return -1;
    }
    if (pal_resolve_shell(opts->shell, shell_path, sizeof(shell_path)) != 0) {
        return -1;
    }

    pal_ensure_sigpipe_ignored();

    if (opts->envp != NULL) {
        merged_env = pal_build_merged_env(opts->envp);
        if (merged_env == NULL) {
            return -1;
        }
    }

    p = (pal_proc_t *) calloc(1, sizeof(*p));
    if (p == NULL) {
        free(merged_env);
        return -1;
    }
    p->pid = -1;
    p->stdin_fd = -1;
    p->stdout_fd = -1;
    p->stderr_fd = -1;
    p->exited = 0;
    p->reaped = 0;
    p->killed = 0;
    p->exit_code = -1;

    if (pthread_mutex_init(&p->state_lock, NULL) != 0) {
        free(p);
        free(merged_env);
        return -1;
    }
    if (pthread_mutex_init(&p->stdin_lock, NULL) != 0) {
        pthread_mutex_destroy(&p->state_lock);
        free(p);
        free(merged_env);
        return -1;
    }
    if (pthread_mutex_init(&p->wait_lock, NULL) != 0) {
        pthread_mutex_destroy(&p->stdin_lock);
        pthread_mutex_destroy(&p->state_lock);
        free(p);
        free(merged_env);
        return -1;
    }

    if (pal_make_pipe_cloexec(in_pipe) != 0 ||
        pal_make_pipe_cloexec(out_pipe) != 0 ||
        pal_make_pipe_cloexec(err_pipe) != 0 ||
        pal_make_pipe_cloexec(sync_pipe) != 0) {
        goto fail_pipes;
    }

    max_open_fd = sysconf(_SC_OPEN_MAX);

    pid = fork();
    if (pid < 0) {
        goto fail_pipes;
    }

    if (pid == 0) {
        /* Child process: async-signal-safe operations only */
        char *argv[4];
        char *empty_env[1] = {NULL};
        char **exec_env = (merged_env != NULL) ? merged_env : (environ != NULL ? environ : empty_env);

        if (setsid() < 0) {
            pal_write_all_errno(sync_pipe[1], errno);
            _exit(127);
        }

        pal_reset_child_signals();

        /* Relocate child-side pipe FDs above 2 so dup2(0/1/2) never clobbers another pipe FD */
        if (pal_relocate_fd_above_std(&sync_pipe[1]) != 0 ||
            pal_relocate_fd_above_std(&in_pipe[0]) != 0 ||
            pal_relocate_fd_above_std(&out_pipe[1]) != 0 ||
            pal_relocate_fd_above_std(&err_pipe[1]) != 0) {
            pal_write_all_errno(sync_pipe[1], errno);
            _exit(127);
        }

        if (pal_dup_std_fd(in_pipe[0], STDIN_FILENO) != 0 ||
            pal_dup_std_fd(out_pipe[1], STDOUT_FILENO) != 0 ||
            pal_dup_std_fd(err_pipe[1], STDERR_FILENO) != 0) {
            pal_write_all_errno(sync_pipe[1], errno);
            _exit(127);
        }

        if (in_pipe[0] > 2) close(in_pipe[0]);
        if (in_pipe[1] > 2) close(in_pipe[1]);
        if (out_pipe[0] > 2) close(out_pipe[0]);
        if (out_pipe[1] > 2) close(out_pipe[1]);
        if (err_pipe[0] > 2) close(err_pipe[0]);
        if (err_pipe[1] > 2) close(err_pipe[1]);
        if (sync_pipe[0] > 2) close(sync_pipe[0]);
        /* Close any other inherited FDs (e.g. non-CLOEXEC sockets/files); keep sync_pipe[1] */
        pal_close_inherited_fds(sync_pipe[1], max_open_fd);

        if (opts->cwd != NULL && opts->cwd[0] != '\0') {
            if (chdir(opts->cwd) != 0) {
                pal_write_all_errno(sync_pipe[1], errno);
                _exit(127);
            }
        }

        argv[0] = shell_path;
        argv[1] = (char *) "-c";
        argv[2] = (char *) opts->cmd;
        argv[3] = NULL;

        execve(shell_path, argv, exec_env);
        pal_write_all_errno(sync_pipe[1], errno);
        _exit(127);
    }

    /* Parent process */
    free(merged_env);
    merged_env = NULL;

    pal_close_fd(&in_pipe[0]);
    pal_close_fd(&out_pipe[1]);
    pal_close_fd(&err_pipe[1]);
    pal_close_fd(&sync_pipe[1]);

    /* Wait for child's setsid()+chdir()+execve() to succeed (EOF) or report errno */
    while (err_read < sizeof(child_err)) {
        ssize_t n = read(sync_pipe[0],
                         ((unsigned char *) &child_err) + err_read,
                         sizeof(child_err) - err_read);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            child_err = errno;
            err_read = sizeof(child_err);
            break;
        }
        if (n == 0) {
            break;
        }
        err_read += (size_t) n;
    }
    pal_close_fd(&sync_pipe[0]);

    if (err_read > 0) {
        int status = 0;
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
        pal_close_fd(&in_pipe[1]);
        pal_close_fd(&out_pipe[0]);
        pal_close_fd(&err_pipe[0]);
        pthread_mutex_destroy(&p->wait_lock);
        pthread_mutex_destroy(&p->stdin_lock);
        pthread_mutex_destroy(&p->state_lock);
        free(p);
        errno = (child_err != 0) ? child_err : EIO;
        return -1;
    }

    {
        int fl = fcntl(in_pipe[1], F_GETFL);
        if (fl >= 0) {
            (void) fcntl(in_pipe[1], F_SETFL, fl | O_NONBLOCK);
        }
    }

    p->pid = pid;
    p->stdin_fd = in_pipe[1];
    p->stdout_fd = out_pipe[0];
    p->stderr_fd = err_pipe[0];
    *proc = p;
    return 0;

fail_pipes:
    pal_close_fd(&in_pipe[0]);
    pal_close_fd(&in_pipe[1]);
    pal_close_fd(&out_pipe[0]);
    pal_close_fd(&out_pipe[1]);
    pal_close_fd(&err_pipe[0]);
    pal_close_fd(&err_pipe[1]);
    pal_close_fd(&sync_pipe[0]);
    pal_close_fd(&sync_pipe[1]);
    pthread_mutex_destroy(&p->wait_lock);
    pthread_mutex_destroy(&p->stdin_lock);
    pthread_mutex_destroy(&p->state_lock);
    free(p);
    free(merged_env);
    return -1;
}

/* Write full buffer to child stdin with poll(POLLOUT) backpressure on EAGAIN;
 * checks stdin_closing under state_lock so close/destroy unblocks writers. */
int pal_proc_write_stdin(pal_proc_t *proc, const void *buf, size_t len) {
    const unsigned char *ptr = (const unsigned char *) buf;
    size_t written = 0;

    if (proc == NULL || (buf == NULL && len > 0)) {
        return -1;
    }
    if (len == 0) {
        return 0;
    }

    pal_ensure_sigpipe_ignored();

    pthread_mutex_lock(&proc->stdin_lock);
    if (proc->stdin_fd < 0) {
        pthread_mutex_unlock(&proc->stdin_lock);
        errno = EPIPE;
        return -1;
    }

    while (written < len) {
        int closing = 0;
        ssize_t n;

        pthread_mutex_lock(&proc->state_lock);
        closing = proc->stdin_closing;
        pthread_mutex_unlock(&proc->state_lock);
        if (closing) {
            pthread_mutex_unlock(&proc->stdin_lock);
            errno = EPIPE;
            return -1;
        }

        n = write(proc->stdin_fd, ptr + written, len - written);
        if (n < 0) {
            int saved_errno = errno;
            if (saved_errno == EINTR) {
                continue;
            }
            if (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK) {
                struct pollfd pfd;
                int prc;
                pfd.fd = proc->stdin_fd;
                pfd.events = POLLOUT;
                pfd.revents = 0;
                prc = poll(&pfd, 1, 50);
                if (prc < 0 && errno != EINTR) {
                    saved_errno = errno;
                    pthread_mutex_unlock(&proc->stdin_lock);
                    errno = saved_errno;
                    return -1;
                }
                if (prc > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
                    pthread_mutex_unlock(&proc->stdin_lock);
                    errno = EPIPE;
                    return -1;
                }
                continue;
            }
            pthread_mutex_unlock(&proc->stdin_lock);
            errno = saved_errno;
            return -1;
        }
        if (n == 0) {
            pthread_mutex_unlock(&proc->stdin_lock);
            errno = EIO;
            return -1;
        }
        written += (size_t) n;
    }

    pthread_mutex_unlock(&proc->stdin_lock);
    return (written > (size_t) INT_MAX) ? INT_MAX : (int) written;
}

void pal_proc_close_stdin(pal_proc_t *proc) {
    if (proc == NULL) {
        return;
    }
    pthread_mutex_lock(&proc->state_lock);
    proc->stdin_closing = 1;
    pthread_mutex_unlock(&proc->state_lock);

    pthread_mutex_lock(&proc->stdin_lock);
    pal_close_fd(&proc->stdin_fd);
    pthread_mutex_unlock(&proc->stdin_lock);
}

int pal_proc_read_output(pal_proc_t *proc, int stream, void *buf, size_t cap) {
    int fd;
    size_t to_read;
    ssize_t n;

    if (proc == NULL || buf == NULL || cap == 0) {
        return -1;
    }

    pthread_mutex_lock(&proc->state_lock);
    if (stream == 1) {
        fd = proc->stdout_fd;
    } else if (stream == 2) {
        fd = proc->stderr_fd;
    } else {
        fd = -1;
    }
    pthread_mutex_unlock(&proc->state_lock);

    if (fd < 0) {
        return -1;
    }

    to_read = (cap > (size_t) INT_MAX) ? (size_t) INT_MAX : cap;
    do {
        n = read(fd, buf, to_read);
    } while (n < 0 && errno == EINTR);

    if (n < 0) {
        return -1;
    }
    return (int) n;
}

int pal_proc_read_output_timeout(pal_proc_t *proc, int stream,
                                 void *buf, size_t cap, int timeout_ms) {
    int fd;
    size_t to_read;
    ssize_t n;
    uint64_t deadline;

    if (proc == NULL || buf == NULL || cap == 0) {
        return -1;
    }
    if (timeout_ms < 0) {
        return pal_proc_read_output(proc, stream, buf, cap);
    }

    pthread_mutex_lock(&proc->state_lock);
    if (stream == 1) {
        fd = proc->stdout_fd;
    } else if (stream == 2) {
        fd = proc->stderr_fd;
    } else {
        fd = -1;
    }
    pthread_mutex_unlock(&proc->state_lock);

    if (fd < 0) {
        return -1;
    }

    {
        uint64_t start_ms = pal_time_ms();
        int wait_ms = timeout_ms;
        deadline = start_ms + (uint64_t) timeout_ms;

        for (;;) {
            struct pollfd pfd;
            int prc;

            pfd.fd = fd;
            pfd.events = POLLIN;
            pfd.revents = 0;
            prc = poll(&pfd, 1, wait_ms);
            if (prc == 0) {
                return PAL_READ_TIMEOUT;
            }
            if (prc < 0) {
                if (errno == EINTR) {
                    uint64_t now;
                    if (timeout_ms == 0) {
                        return PAL_READ_TIMEOUT;
                    }
                    now = pal_time_ms();
                    if (now >= deadline) {
                        return PAL_READ_TIMEOUT;
                    }
                    {
                        uint64_t rem = deadline - now;
                        wait_ms = (rem > (uint64_t) INT_MAX) ? INT_MAX : (int) rem;
                    }
                    continue;
                }
                return -1;
            }
            if ((pfd.revents & POLLNVAL) != 0) {
                return -1;
            }
            break;
        }
    }

    to_read = (cap > (size_t) INT_MAX) ? (size_t) INT_MAX : cap;
    do {
        n = read(fd, buf, to_read);
    } while (n < 0 && errno == EINTR);

    if (n < 0) {
        return -1;
    }
    return (int) n;
}

/* Send SIGKILL to the entire child process group (-pid) while the child PID
 * is still pinned (!reaped), falling back to single-pid kill if the leader has
 * not exited and has left the group. Never signals after waitpid() reap. */
int pal_proc_kill_tree(pal_proc_t *proc) {
    int rc;
    int saved_errno = 0;

    if (proc == NULL) {
        return -1;
    }

    pthread_mutex_lock(&proc->state_lock);
    proc->killed = 1;
    if (proc->reaped || proc->pid <= 0) {
        pthread_mutex_unlock(&proc->state_lock);
        return 0;
    }

    rc = kill(-proc->pid, SIGKILL);
    if (rc != 0) {
        saved_errno = errno;
        if (saved_errno == ESRCH) {
            if (!proc->exited) {
                rc = kill(proc->pid, SIGKILL);
                if (rc != 0 && errno == ESRCH) {
                    rc = 0;
                }
            } else {
                rc = 0;
            }
        }
    }
    pthread_mutex_unlock(&proc->state_lock);
    return rc == 0 ? 0 : -1;
}

static int pal_decode_wait_status(int status) {
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    return -1;
}

/* Wait (blocking or non-blocking) for child termination. When waitid(WNOWAIT)
 * is supported, keeps the child zombie pinned (reaped=0, pid>0) until
 * pal_proc_destroy() so kill(-pid, SIGKILL) stays safe against PID/PGID reuse
 * during output drain. Returns 1 if exited, 0 if still running (nonblock only),
 * or -1 on error. */
static int pal_proc_wait_internal(pal_proc_t *proc, int *exit_code, bool nonblock) {
    pid_t pid;
    int status = 0;
    int code = -1;
    pid_t w;
    int used_nowait = 0;

    if (proc == NULL) {
        return -1;
    }

    pthread_mutex_lock(&proc->wait_lock);

    pthread_mutex_lock(&proc->state_lock);
    if (proc->exited) {
        code = proc->exit_code;
        pthread_mutex_unlock(&proc->state_lock);
        pthread_mutex_unlock(&proc->wait_lock);
        if (exit_code != NULL) {
            *exit_code = code;
        }
        return 1;
    }
    pid = proc->pid;
    pthread_mutex_unlock(&proc->state_lock);

    if (pid <= 0) {
        pthread_mutex_unlock(&proc->wait_lock);
        return -1;
    }

#if defined(WNOWAIT) && defined(WEXITED)
    {
        siginfo_t si;
        int wid_rc;
        int flags = WEXITED | WNOWAIT | (nonblock ? WNOHANG : 0);
        do {
            memset(&si, 0, sizeof(si));
            wid_rc = waitid(P_PID, (id_t) pid, &si, flags);
        } while (wid_rc < 0 && errno == EINTR);

        if (wid_rc == 0) {
            if (nonblock && si.si_pid == 0) {
                pthread_mutex_unlock(&proc->wait_lock);
                return 0;
            }
            if (si.si_code == CLD_EXITED) {
                code = si.si_status;
            } else if (si.si_code == CLD_KILLED || si.si_code == CLD_DUMPED) {
                code = 128 + si.si_status;
            } else {
                code = -1;
            }
            pthread_mutex_lock(&proc->state_lock);
            proc->exited = 1;
            proc->exit_code = code;
            pthread_mutex_unlock(&proc->state_lock);
            used_nowait = 1;
        } else if (errno != ENOSYS) {
            int saved_errno = errno;
            pthread_mutex_unlock(&proc->wait_lock);
            errno = saved_errno;
            return -1;
        }
    }
#endif

    if (!used_nowait) {
        if (!nonblock) {
            pthread_mutex_lock(&proc->state_lock);
            if (proc->killed && !proc->reaped && proc->pid > 0) {
                (void) kill(-proc->pid, SIGKILL);
            }
            pthread_mutex_unlock(&proc->state_lock);
        }

        do {
            w = waitpid(pid, &status, nonblock ? WNOHANG : 0);
        } while (w < 0 && errno == EINTR);

        if (nonblock && w == 0) {
            pthread_mutex_unlock(&proc->wait_lock);
            return 0;
        }
        if (w < 0) {
            int saved_errno = errno;
            pthread_mutex_unlock(&proc->wait_lock);
            errno = saved_errno;
            return -1;
        }

        code = pal_decode_wait_status(status);
        pthread_mutex_lock(&proc->state_lock);
        proc->exited = 1;
        proc->reaped = 1;
        proc->exit_code = code;
        proc->pid = -1;
        pthread_mutex_unlock(&proc->state_lock);
    }

    pthread_mutex_unlock(&proc->wait_lock);

    if (exit_code != NULL) {
        *exit_code = code;
    }
    return 1;
}

int pal_proc_try_wait(pal_proc_t *proc, int *exit_code) {
    return pal_proc_wait_internal(proc, exit_code, true);
}

int pal_proc_wait(pal_proc_t *proc, int *exit_code) {
    return (pal_proc_wait_internal(proc, exit_code, false) == 1) ? 0 : -1;
}

void pal_proc_destroy(pal_proc_t *proc) {
    int need_cleanup = 0;

    if (proc == NULL) {
        return;
    }

    pal_proc_close_stdin(proc);

    pthread_mutex_lock(&proc->state_lock);
    need_cleanup = (!proc->exited && !proc->reaped && proc->pid > 0);
    pthread_mutex_unlock(&proc->state_lock);

    if (need_cleanup) {
        (void) pal_proc_kill_tree(proc);
        (void) pal_proc_wait(proc, NULL);
    }

    pthread_mutex_lock(&proc->state_lock);
    if (!proc->reaped && proc->pid > 0) {
        pid_t pid = proc->pid;
        int status = 0;
        (void) kill(-pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
        }
        proc->reaped = 1;
        proc->exited = 1;
        proc->pid = -1;
    }
    pal_close_fd(&proc->stdout_fd);
    pal_close_fd(&proc->stderr_fd);
    pthread_mutex_unlock(&proc->state_lock);

    pthread_mutex_destroy(&proc->wait_lock);
    pthread_mutex_destroy(&proc->stdin_lock);
    pthread_mutex_destroy(&proc->state_lock);
    free(proc);
}

int pal_file_atomic_rename(const char *tmp_path, const char *final_path) {
    if (tmp_path == NULL || final_path == NULL) {
        errno = EINVAL;
        return -1;
    }
    return rename(tmp_path, final_path) == 0 ? 0 : -1;
}

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1u << 0)
#endif

int pal_file_atomic_publish(const char *tmp_path, const char *final_path, bool overwrite) {
    if (tmp_path == NULL || final_path == NULL) {
        errno = EINVAL;
        return PAL_PUBLISH_ERR;
    }
    if (overwrite) {
        return pal_file_atomic_rename(tmp_path, final_path) == 0
                   ? PAL_PUBLISH_OK
                   : PAL_PUBLISH_ERR;
    }

#if defined(__linux__) && defined(SYS_renameat2)
    {
        long r = syscall(SYS_renameat2, AT_FDCWD, tmp_path, AT_FDCWD, final_path,
                         (unsigned int) RENAME_NOREPLACE);
        if (r == 0) {
            return PAL_PUBLISH_OK;
        }
        if (errno == EEXIST) {
            return PAL_PUBLISH_EXISTS;
        }
        if (errno != ENOSYS && errno != EINVAL && errno != EOPNOTSUPP) {
            return PAL_PUBLISH_ERR;
        }
    }
#endif

    /* POSIX atomic no-replace fallback via hard link + unlink */
    if (link(tmp_path, final_path) == 0) {
        (void) unlink(tmp_path);
        return PAL_PUBLISH_OK;
    }
    if (errno == EEXIST) {
        return PAL_PUBLISH_EXISTS;
    }
    if (errno == EPERM || errno == EOPNOTSUPP || errno == ENOTSUP) {
        struct stat st;
        if (lstat(final_path, &st) == 0) {
            return PAL_PUBLISH_EXISTS;
        }
        return pal_file_atomic_rename(tmp_path, final_path) == 0
                   ? PAL_PUBLISH_OK
                   : PAL_PUBLISH_ERR;
    }
    return PAL_PUBLISH_ERR;
}

int pal_file_remove(const char *path) {
    if (path == NULL) {
        return -1;
    }
    return unlink(path) == 0 ? 0 : -1;
}

int pal_file_chmod(const char *path, uint32_t mode) {
    if (path == NULL) {
        return -1;
    }
    return chmod(path, (mode_t) mode) == 0 ? 0 : -1;
}

static uint64_t pal_stat_mtime_ms(const struct stat *st) {
    if (st == NULL) {
        return 0u;
    }
#if defined(__APPLE__)
    if (st->st_mtimespec.tv_sec < 0) {
        return 0u;
    }
    return (uint64_t) st->st_mtimespec.tv_sec * 1000ULL +
           (uint64_t) (st->st_mtimespec.tv_nsec / 1000000L);
#elif defined(_POSIX_C_SOURCE) && _POSIX_C_SOURCE >= 200809L
    if (st->st_mtim.tv_sec < 0) {
        return 0u;
    }
    return (uint64_t) st->st_mtim.tv_sec * 1000ULL +
           (uint64_t) (st->st_mtim.tv_nsec / 1000000L);
#elif defined(__linux__)
    if (st->st_mtim.tv_sec < 0) {
        return 0u;
    }
    return (uint64_t) st->st_mtim.tv_sec * 1000ULL +
           (uint64_t) (st->st_mtim.tv_nsec / 1000000L);
#else
    if (st->st_mtime < 0) {
        return 0u;
    }
    return (uint64_t) st->st_mtime * 1000ULL;
#endif
}

int pal_file_seek(FILE *fp, uint64_t offset) {
    off_t off;
    if (fp == NULL || offset > (uint64_t) INT64_MAX) {
        errno = EINVAL;
        return -1;
    }
    off = (off_t) offset;
    if (off < 0 || (uint64_t) off != offset) {
        errno = EINVAL;
        return -1;
    }
    return fseeko(fp, off, SEEK_SET) == 0 ? 0 : -1;
}

int pal_file_truncate(FILE *fp, uint64_t size) {
    off_t off;
    int fd;
    if (fp == NULL || size > (uint64_t) INT64_MAX) {
        errno = EINVAL;
        return -1;
    }
    off = (off_t) size;
    if (off < 0 || (uint64_t) off != size) {
        errno = EINVAL;
        return -1;
    }
    if (fflush(fp) != 0) {
        return -1;
    }
    fd = fileno(fp);
    if (fd < 0) {
        return -1;
    }
    while (ftruncate(fd, off) != 0) {
        if (errno == EINTR) {
            continue;
        }
        return -1;
    }
    clearerr(fp);
    return fseeko(fp, off, SEEK_SET) == 0 ? 0 : -1;
}

int pal_file_stat_fp(FILE *fp, uint64_t *out_size, uint64_t *out_mtime_ms) {
    struct stat st;
    int fd;
    if (fp == NULL) {
        errno = EINVAL;
        return -1;
    }
    fd = fileno(fp);
    if (fd < 0 || fstat(fd, &st) != 0) {
        return -1;
    }
    if (out_size != NULL) {
        *out_size = (st.st_size >= 0) ? (uint64_t) st.st_size : 0u;
    }
    if (out_mtime_ms != NULL) {
        *out_mtime_ms = pal_stat_mtime_ms(&st);
    }
    return 0;
}

int pal_path_stat(const char *path, bool follow_links, pal_stat_t *out) {
    struct stat st;
    int rc;

    if (path == NULL || path[0] == '\0' || out == NULL) {
        errno = EINVAL;
        return -1;
    }
    memset(out, 0, sizeof(*out));
    rc = follow_links ? stat(path, &st) : lstat(path, &st);
    if (rc != 0) {
        return -1;
    }
    out->is_link = S_ISLNK(st.st_mode);
    out->is_dir = S_ISDIR(st.st_mode);
    out->is_reg = S_ISREG(st.st_mode);
    out->size = (st.st_size >= 0) ? (uint64_t) st.st_size : 0u;
    out->mode = (uint32_t) (st.st_mode & 07777u);
    out->mtime_ms = pal_stat_mtime_ms(&st);
    return 0;
}

int pal_path_realpath(const char *path, char *out, size_t out_cap) {
    char resolved[PATH_MAX];
    size_t len;

    if (path == NULL || path[0] == '\0' || out == NULL || out_cap == 0u) {
        errno = EINVAL;
        return -1;
    }
    if (realpath(path, resolved) == NULL) {
        return -1;
    }
    len = strlen(resolved);
    if (len >= out_cap) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(out, resolved, len + 1u);
    return 0;
}

FILE *pal_file_open_excl(const char *path) {
    int flags = O_CREAT | O_EXCL | O_WRONLY;
    int fd;
    FILE *fp;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return NULL;
    }
    fd = open(path, flags, 0600);
    if (fd < 0) {
        return NULL;
    }
    fp = fdopen(fd, "wb");
    if (fp == NULL) {
        int saved = errno;
        close(fd);
        (void) unlink(path);
        errno = saved;
        return NULL;
    }
    return fp;
}

FILE *pal_file_open_rw_existing(const char *path) {
    int flags = O_RDWR | O_NONBLOCK;
    int fd;
    int fl;
    struct stat st;
    FILE *fp;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
#ifdef O_NOCTTY
    flags |= O_NOCTTY;
#endif
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return NULL;
    }
    do {
        fd = open(path, flags);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
#if defined(EMLINK)
        if (errno == EMLINK) {
            errno = ELOOP;
        }
#endif
#if defined(EFTYPE)
        if (errno == EFTYPE) {
            errno = ELOOP;
        }
#endif
        return NULL;
    }
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return NULL;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        errno = S_ISDIR(st.st_mode) ? EISDIR : EINVAL;
        return NULL;
    }
    fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || ((fl & O_NONBLOCK) != 0 && fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) != 0)) {
        int saved = errno;
        close(fd);
        errno = saved;
        return NULL;
    }
    fp = fdopen(fd, "r+b");
    if (fp == NULL) {
        int saved = errno;
        close(fd);
        errno = saved;
        return NULL;
    }
    return fp;
}

FILE *pal_file_open_read_reg_ex(const char *path, bool follow_links,
                                uint64_t *out_size, uint32_t *out_mode,
                                uint64_t *out_mtime_ms) {
    int oflags = O_RDONLY | O_NONBLOCK;
    int fd;
    int fl;
    struct stat st;
    FILE *fp;

    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return NULL;
    }
#ifdef O_CLOEXEC
    oflags |= O_CLOEXEC;
#endif
#ifdef O_NOCTTY
    oflags |= O_NOCTTY;
#endif
#ifdef O_NOFOLLOW
    if (!follow_links) {
        oflags |= O_NOFOLLOW;
    }
#else
    (void) follow_links;
#endif
    fd = open(path, oflags);
    if (fd < 0) {
        if (!follow_links) {
#if defined(EMLINK)
            if (errno == EMLINK) {
                errno = ELOOP;
            }
#endif
#if defined(EFTYPE)
            if (errno == EFTYPE) {
                errno = ELOOP;
            }
#endif
        }
        return NULL;
    }
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return NULL;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        errno = S_ISDIR(st.st_mode) ? EISDIR : EINVAL;
        return NULL;
    }
    fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0 && (fl & O_NONBLOCK) != 0) {
        (void) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    }
    fp = fdopen(fd, "rb");
    if (fp == NULL) {
        int saved = errno;
        close(fd);
        errno = saved;
        return NULL;
    }
    if (out_size != NULL) {
        *out_size = (st.st_size >= 0) ? (uint64_t) st.st_size : 0u;
    }
    if (out_mode != NULL) {
        *out_mode = (uint32_t) (st.st_mode & 07777u);
    }
    if (out_mtime_ms != NULL) {
        *out_mtime_ms = pal_stat_mtime_ms(&st);
    }
    return fp;
}

FILE *pal_file_open_read_reg(const char *path, bool follow_links,
                             uint64_t *out_size, uint32_t *out_mode) {
    return pal_file_open_read_reg_ex(path, follow_links, out_size, out_mode, NULL);
}

void pal_flag_set(pal_atomic_flag_t *flag) {
    if (flag != NULL) {
        __atomic_store_n(flag, 1, __ATOMIC_RELEASE);
    }
}

bool pal_flag_get(const pal_atomic_flag_t *flag) {
    if (flag == NULL) {
        return false;
    }
    return __atomic_load_n(flag, __ATOMIC_ACQUIRE) != 0;
}

void pal_sleep_ms(uint32_t ms) {
    struct timespec req;
    struct timespec rem;
    if (ms == 0u) {
        return;
    }
    req.tv_sec = (time_t) (ms / 1000u);
    req.tv_nsec = (long) ((ms % 1000u) * 1000000u);
    while (nanosleep(&req, &rem) < 0 && errno == EINTR) {
        req = rem;
    }
}

static bool pal_has_deleted_suffix(const char *path) {
    static const char k_del[] = " (deleted)";
    size_t plen;
    size_t dlen = sizeof(k_del) - 1u;
    if (path == NULL) {
        return false;
    }
    plen = strlen(path);
    return plen >= dlen && memcmp(path + plen - dlen, k_del, dlen) == 0;
}

static int pal_kernel_self_exe(char *out, size_t out_cap) {
#if defined(__linux__)
    char buf[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1u);
    if (n <= 0 || (size_t) n >= sizeof(buf)) {
        return -1;
    }
    buf[n] = '\0';
    if (pal_has_deleted_suffix(buf)) {
        errno = ENOENT;
        return -1;
    }
    if ((size_t) n >= out_cap) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(out, buf, (size_t) n + 1u);
    return 0;
#elif defined(__APPLE__)
    uint32_t sz = 0;
    char *raw = NULL;
    char resolved[PATH_MAX];
    size_t len;
    (void) _NSGetExecutablePath(NULL, &sz);
    if (sz == 0u || sz > 65536u) {
        errno = ENOENT;
        return -1;
    }
    raw = (char *) malloc((size_t) sz + 1u);
    if (raw == NULL) {
        errno = ENOMEM;
        return -1;
    }
    if (_NSGetExecutablePath(raw, &sz) != 0) {
        free(raw);
        errno = ENOENT;
        return -1;
    }
    raw[sz] = '\0';
    if (realpath(raw, resolved) == NULL) {
        free(raw);
        return -1;
    }
    free(raw);
    len = strlen(resolved);
    if (len >= out_cap) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(out, resolved, len + 1u);
    return 0;
#else
    (void) out;
    (void) out_cap;
    errno = ENOSYS;
    return -1;
#endif
}

/* Normalize parent directory of candidate_path via realpath() while preserving
 * the final path component intact (so final symlinks remain intact). */
static int pal_normalize_logical_path(const char *candidate, char *out, size_t out_cap) {
    char abs_buf[PATH_MAX];
    const char *slash;
    char parent[PATH_MAX];
    char norm_parent[PATH_MAX];
    const char *leaf;
    size_t plen;
    size_t nplen;
    size_t llen;

    if (candidate == NULL || candidate[0] == '\0') {
        return -1;
    }
    if (candidate[0] == '/') {
        if (strlen(candidate) >= sizeof(abs_buf)) {
            return -1;
        }
        pal_copy_str(abs_buf, sizeof(abs_buf), candidate);
    } else {
        char cwd[PATH_MAX];
        size_t clen;
        size_t klen;
        if (getcwd(cwd, sizeof(cwd)) == NULL) {
            return -1;
        }
        clen = strlen(cwd);
        klen = strlen(candidate);
        if (clen + 1u + klen >= sizeof(abs_buf)) {
            return -1;
        }
        memcpy(abs_buf, cwd, clen);
        if (clen == 0u || cwd[clen - 1u] != '/') {
            abs_buf[clen++] = '/';
        }
        memcpy(abs_buf + clen, candidate, klen + 1u);
    }

    slash = strrchr(abs_buf, '/');
    if (slash == NULL) {
        return -1;
    }
    leaf = slash + 1;
    if (leaf[0] == '\0' || strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0) {
        return pal_path_realpath(abs_buf, out, out_cap);
    }
    plen = (slash == abs_buf) ? 1u : (size_t) (slash - abs_buf);
    if (plen >= sizeof(parent)) {
        return -1;
    }
    memcpy(parent, abs_buf, plen);
    parent[plen] = '\0';

    if (realpath(parent, norm_parent) == NULL) {
        return -1;
    }
    nplen = strlen(norm_parent);
    llen = strlen(leaf);
    if (nplen == 1u && norm_parent[0] == '/') {
        if (1u + llen >= out_cap) {
            errno = ENAMETOOLONG;
            return -1;
        }
        out[0] = '/';
        memcpy(out + 1, leaf, llen + 1u);
        return 0;
    }
    if (nplen + 1u + llen >= out_cap) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(out, norm_parent, nplen);
    out[nplen] = '/';
    memcpy(out + nplen + 1u, leaf, llen + 1u);
    return 0;
}

static int pal_resolve_argv0_logical(const char *argv0, char *out, size_t out_cap) {
    const char *path_env;
    const char *seg;

    if (argv0 == NULL || argv0[0] == '\0') {
        return -1;
    }
    if (strchr(argv0, '/') != NULL) {
        return pal_normalize_logical_path(argv0, out, out_cap);
    }
    path_env = getenv("PATH");
    if (path_env == NULL || path_env[0] == '\0') {
        return -1;
    }
    seg = path_env;
    for (;;) {
        const char *colon = strchr(seg, ':');
        size_t dlen = (colon != NULL) ? (size_t) (colon - seg) : strlen(seg);
        char cand[PATH_MAX];
        size_t alen = strlen(argv0);
        if (dlen == 0u) {
            if (2u + alen < sizeof(cand)) {
                cand[0] = '.';
                cand[1] = '/';
                memcpy(cand + 2, argv0, alen + 1u);
                if (pal_is_executable_file(cand) &&
                    pal_normalize_logical_path(cand, out, out_cap) == 0) {
                    return 0;
                }
            }
        } else if (dlen + 1u + alen < sizeof(cand)) {
            memcpy(cand, seg, dlen);
            if (cand[dlen - 1u] != '/') {
                cand[dlen++] = '/';
            }
            memcpy(cand + dlen, argv0, alen + 1u);
            if (pal_is_executable_file(cand) &&
                pal_normalize_logical_path(cand, out, out_cap) == 0) {
                return 0;
            }
        }
        if (colon == NULL) {
            break;
        }
        seg = colon + 1;
    }
    return -1;
}

int pal_self_exe_path(const char *argv0, char *out, size_t out_cap) {
    char kernel_path[PATH_MAX];
    char logical_path[PATH_MAX];
    bool has_kernel = false;
    bool has_logical = false;

    if (out == NULL || out_cap == 0u) {
        errno = EINVAL;
        return -1;
    }
    out[0] = '\0';

    if (pal_kernel_self_exe(kernel_path, sizeof(kernel_path)) == 0) {
        has_kernel = true;
    }
    if (pal_resolve_argv0_logical(argv0, logical_path, sizeof(logical_path)) == 0) {
        has_logical = true;
    }

    if (has_logical && has_kernel) {
        struct stat st_log;
        struct stat st_ker;
        if (stat(logical_path, &st_log) == 0 &&
            stat(kernel_path, &st_ker) == 0 &&
            st_log.st_dev == st_ker.st_dev &&
            st_log.st_ino == st_ker.st_ino) {
            size_t len = strlen(logical_path);
            if (len >= out_cap) {
                errno = ENAMETOOLONG;
                return -1;
            }
            memcpy(out, logical_path, len + 1u);
            return 0;
        }
    }

    if (has_kernel) {
        size_t len = strlen(kernel_path);
        if (len >= out_cap) {
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(out, kernel_path, len + 1u);
        return 0;
    }

    if (has_logical && pal_is_executable_file(logical_path)) {
        size_t len = strlen(logical_path);
        if (len >= out_cap) {
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(out, logical_path, len + 1u);
        return 0;
    }

    errno = ENOENT;
    return -1;
}

int pal_path_is_executable(const char *path) {
    struct stat st;
    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }
    if (stat(path, &st) != 0) {
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        errno = S_ISDIR(st.st_mode) ? EISDIR : EACCES;
        return -1;
    }
    if (access(path, X_OK) != 0) {
        return -1;
    }
    return 0;
}

static void pal_append_bounded(char *dst, size_t cap, size_t *pos,
                               const char *src, size_t len) {
    size_t avail;
    size_t take;
    if (dst == NULL || cap == 0u || pos == NULL || len == 0u) {
        return;
    }
    if (*pos >= cap - 1u) {
        return;
    }
    avail = (cap - 1u) - *pos;
    take = (len < avail) ? len : avail;
    memcpy(dst + *pos, src, take);
    *pos += take;
    dst[*pos] = '\0';
}

static void pal_probe_report_errno(int fd, int err_val) {
    ssize_t r = write(fd, &err_val, sizeof(err_val));
    (void) r;
}

static void pal_reap_probe_child(pid_t pid, bool force_kill, int *out_status) {
    int status = 0;
    if (pid <= 0) {
        return;
    }
    if (force_kill) {
        /* Kill the child session's process group (including escaped descendants)
         * before reaping pid so the PID/PGID cannot be reused while killing. */
        (void) kill(-pid, SIGKILL);
        (void) kill(pid, SIGKILL);
    }
    while (waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR) {
            continue;
        }
        break;
    }
    if (out_status != NULL) {
        *out_status = status;
    }
}

int pal_run_probe(const char *exe_path,
                  const char *const *argv,
                  uint32_t timeout_ms,
                  const pal_atomic_flag_t *cancel_flag,
                  char *stdout_buf, size_t stdout_cap,
                  char *stderr_buf, size_t stderr_cap,
                  int *out_exit_code,
                  char *err_buf, size_t err_cap) {
    int out_pipe[2] = { -1, -1 };
    int err_pipe[2] = { -1, -1 };
    int sync_pipe[2] = { -1, -1 };
    long max_open_fd;
    pid_t pid;
    int child_errno = 0;
    ssize_t sn;
    size_t out_pos = 0u;
    size_t err_pos = 0u;
    uint32_t eff_timeout_ms = (timeout_ms > 0u) ? timeout_ms : 10000u;
    uint64_t deadline_ms;
    int status = 0;

    if (stdout_buf != NULL && stdout_cap > 0u) {
        stdout_buf[0] = '\0';
    }
    if (stderr_buf != NULL && stderr_cap > 0u) {
        stderr_buf[0] = '\0';
    }
    if (err_buf != NULL && err_cap > 0u) {
        err_buf[0] = '\0';
    }
    if (out_exit_code != NULL) {
        *out_exit_code = -1;
    }

    if (exe_path == NULL || exe_path[0] == '\0' || argv == NULL || argv[0] == NULL) {
        errno = EINVAL;
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap, "invalid probe arguments");
        }
        return PAL_PROBE_ERR;
    }

    if (pal_flag_get(cancel_flag)) {
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap, "probe canceled");
        }
        return PAL_PROBE_CANCELED;
    }

    pal_ensure_sigpipe_ignored();
    if (pal_make_pipe_cloexec(out_pipe) != 0 ||
        pal_make_pipe_cloexec(err_pipe) != 0 ||
        pal_make_pipe_cloexec(sync_pipe) != 0) {
        int saved = errno;
        pal_close_fd(&out_pipe[0]);
        pal_close_fd(&out_pipe[1]);
        pal_close_fd(&err_pipe[0]);
        pal_close_fd(&err_pipe[1]);
        pal_close_fd(&sync_pipe[0]);
        pal_close_fd(&sync_pipe[1]);
        errno = saved;
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap, "pipe creation failed: %s", strerror(saved));
        }
        return PAL_PROBE_ERR;
    }

    max_open_fd = sysconf(_SC_OPEN_MAX);
    pid = fork();
    if (pid < 0) {
        int saved = errno;
        pal_close_fd(&out_pipe[0]);
        pal_close_fd(&out_pipe[1]);
        pal_close_fd(&err_pipe[0]);
        pal_close_fd(&err_pipe[1]);
        pal_close_fd(&sync_pipe[0]);
        pal_close_fd(&sync_pipe[1]);
        errno = saved;
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap, "fork failed: %s", strerror(saved));
        }
        return PAL_PROBE_ERR;
    }

    if (pid == 0) {
        int devnull;
        int e;
        if (setsid() < 0) {
            e = errno;
            pal_probe_report_errno(sync_pipe[1], e);
            _exit(127);
        }
        pal_reset_child_signals();

        pal_close_fd(&out_pipe[0]);
        pal_close_fd(&err_pipe[0]);
        pal_close_fd(&sync_pipe[0]);

        if (pal_relocate_fd_above_std(&out_pipe[1]) != 0 ||
            pal_relocate_fd_above_std(&err_pipe[1]) != 0 ||
            pal_relocate_fd_above_std(&sync_pipe[1]) != 0) {
            e = errno;
            pal_probe_report_errno(sync_pipe[1], e);
            _exit(127);
        }

        devnull = open("/dev/null", O_RDONLY);
        if (devnull < 0) {
            e = errno;
            pal_probe_report_errno(sync_pipe[1], e);
            _exit(127);
        }
        if (pal_dup_std_fd(devnull, STDIN_FILENO) != 0) {
            e = errno;
            pal_probe_report_errno(sync_pipe[1], e);
            _exit(127);
        }
        if (devnull > 2) {
            close(devnull);
        }
        if (pal_dup_std_fd(out_pipe[1], STDOUT_FILENO) != 0 ||
            pal_dup_std_fd(err_pipe[1], STDERR_FILENO) != 0) {
            e = errno;
            pal_probe_report_errno(sync_pipe[1], e);
            _exit(127);
        }

        pal_close_inherited_fds(sync_pipe[1], max_open_fd);

        execv(exe_path, (char *const *) argv);
        e = errno;
        pal_probe_report_errno(sync_pipe[1], e);
        _exit(127);
    }

    /* Parent */
    pal_close_fd(&out_pipe[1]);
    pal_close_fd(&err_pipe[1]);
    pal_close_fd(&sync_pipe[1]);

    {
        unsigned char *dst = (unsigned char *) &child_errno;
        size_t got = 0u;
        int sync_read_err = 0;
        while (got < sizeof(child_errno)) {
            sn = read(sync_pipe[0], dst + got, sizeof(child_errno) - got);
            if (sn > 0) {
                got += (size_t) sn;
            } else if (sn == 0) {
                break;
            } else if (errno == EINTR) {
                continue;
            } else {
                sync_read_err = errno;
                break;
            }
        }
        pal_close_fd(&sync_pipe[0]);

        if (sync_read_err != 0 || got > 0u) {
            pal_close_fd(&out_pipe[0]);
            pal_close_fd(&err_pipe[0]);
            pal_reap_probe_child(pid, sync_read_err != 0, NULL);
            if (sync_read_err != 0) {
                errno = sync_read_err;
                if (err_buf != NULL && err_cap > 0u) {
                    opslet_snprintf(err_buf, err_cap, "probe sync pipe read failed: %s",
                             strerror(sync_read_err));
                }
            } else {
                if (got < sizeof(child_errno) || child_errno == 0) {
                    child_errno = ENOEXEC;
                }
                errno = child_errno;
                if (err_buf != NULL && err_cap > 0u) {
                    opslet_snprintf(err_buf, err_cap, "failed to execute target binary: %s",
                             strerror(child_errno));
                }
            }
            return PAL_PROBE_ERR;
        }
    }

    {
        int fl = fcntl(out_pipe[0], F_GETFL, 0);
        if (fl >= 0) {
            (void) fcntl(out_pipe[0], F_SETFL, fl | O_NONBLOCK);
        }
        fl = fcntl(err_pipe[0], F_GETFL, 0);
        if (fl >= 0) {
            (void) fcntl(err_pipe[0], F_SETFL, fl | O_NONBLOCK);
        }
    }

    deadline_ms = pal_time_ms() + (uint64_t) eff_timeout_ms;

    for (;;) {
        uint64_t now_ms;
        struct pollfd pfds[2];
        nfds_t nfds = 0;
        int out_idx = -1;
        int err_idx = -1;
        int wait_ms;
        int prc;

        if (pal_flag_get(cancel_flag)) {
            pal_close_fd(&out_pipe[0]);
            pal_close_fd(&err_pipe[0]);
            pal_reap_probe_child(pid, true, NULL);
            if (err_buf != NULL && err_cap > 0u) {
                opslet_snprintf(err_buf, err_cap, "probe canceled");
            }
            return PAL_PROBE_CANCELED;
        }

        if (out_pipe[0] >= 0) {
            out_idx = (int) nfds;
            pfds[nfds].fd = out_pipe[0];
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (err_pipe[0] >= 0) {
            err_idx = (int) nfds;
            pfds[nfds].fd = err_pipe[0];
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        /* Only reap once both pipes have reached EOF so the child zombie keeps
         * pid/pgid pinned against OS reuse if a timeout or cancel kills -pid. */
        if (nfds == 0) {
            pid_t w;
            do {
                w = waitpid(pid, &status, WNOHANG);
            } while (w < 0 && errno == EINTR);
            if (w == pid) {
                break;
            }
            if (w < 0 && errno == ECHILD) {
                /* Fail-closed: never treat lost child status as exit 0, and never
                 * kill -pid once the child is no longer in our wait table. */
                errno = ECHILD;
                if (err_buf != NULL && err_cap > 0u) {
                    opslet_snprintf(err_buf, err_cap, "probe child status lost (ECHILD)");
                }
                return PAL_PROBE_ERR;
            }
        }

        now_ms = pal_time_ms();
        if (now_ms >= deadline_ms) {
            pal_close_fd(&out_pipe[0]);
            pal_close_fd(&err_pipe[0]);
            pal_reap_probe_child(pid, true, NULL);
            errno = ETIMEDOUT;
            if (err_buf != NULL && err_cap > 0u) {
                opslet_snprintf(err_buf, err_cap, "probe timed out after %u ms",
                         (unsigned) eff_timeout_ms);
            }
            return PAL_PROBE_TIMEOUT;
        }

        {
            uint64_t rem = deadline_ms - now_ms;
            uint64_t cap_ms = (nfds > 0) ? 50u : 10u;
            wait_ms = (rem > cap_ms) ? (int) cap_ms : (int) rem;
        }

        if (nfds > 0) {
            prc = poll(pfds, nfds, wait_ms);
            if (prc > 0) {
                char chunk[512];
                if (out_idx >= 0 && (pfds[out_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                    int iter;
                    /* Bounded per-tick drain (<=16 KiB) so continuous writers cannot starve
                     * deadline_ms or cancel_flag checks in the outer loop. */
                    for (iter = 0; iter < 32; iter++) {
                        ssize_t n = read(out_pipe[0], chunk, sizeof(chunk));
                        if (n > 0) {
                            pal_append_bounded(stdout_buf, stdout_cap, &out_pos, chunk, (size_t) n);
                        } else if (n == 0) {
                            pal_close_fd(&out_pipe[0]);
                            break;
                        } else if (errno == EINTR) {
                            continue;
                        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            break;
                        } else {
                            pal_close_fd(&out_pipe[0]);
                            break;
                        }
                    }
                }
                if (err_idx >= 0 && (pfds[err_idx].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
                    int iter;
                    for (iter = 0; iter < 32; iter++) {
                        ssize_t n = read(err_pipe[0], chunk, sizeof(chunk));
                        if (n > 0) {
                            pal_append_bounded(stderr_buf, stderr_cap, &err_pos, chunk, (size_t) n);
                        } else if (n == 0) {
                            pal_close_fd(&err_pipe[0]);
                            break;
                        } else if (errno == EINTR) {
                            continue;
                        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            break;
                        } else {
                            pal_close_fd(&err_pipe[0]);
                            break;
                        }
                    }
                }
            }
        } else {
            pal_sleep_ms((uint32_t) (wait_ms > 0 ? wait_ms : 1));
        }
    }

    pal_close_fd(&out_pipe[0]);
    pal_close_fd(&err_pipe[0]);

    if (out_exit_code != NULL) {
        if (WIFEXITED(status)) {
            *out_exit_code = WEXITSTATUS(status);
        } else if (WIFSIGNALED(status)) {
            *out_exit_code = 128 + WTERMSIG(status);
        } else {
            *out_exit_code = 1;
        }
    }
    return PAL_PROBE_OK;
}

int pal_exec_self(const char *exe_path, char *const *argv) {
    long max_open_fd;

    if (exe_path == NULL || exe_path[0] == '\0' || argv == NULL || argv[0] == NULL) {
        errno = EINVAL;
        return -1;
    }

    max_open_fd = sysconf(_SC_OPEN_MAX);
    pal_close_inherited_fds(-1, max_open_fd);
    pal_reset_child_signals();

    execv(exe_path, argv);
    return -1;
}
