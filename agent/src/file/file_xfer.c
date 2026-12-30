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

#include "file/file_xfer.h"

#include "dispatcher.h"
#include "opslet/fmt.h"
#include "opslet/hash.h"
#include "opslet/pal.h"
#include "opslet/protocol.h"
#include "opslet/sec.h"
#include "opslet/util.h"
#include "transport/transport_mgr.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/syscall.h>
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE 1
#endif
#endif
#endif

#define FILE_XFER_POOL_CAP         8u
#define FILE_XFER_RESUME_MAX       32u
#define FILE_XFER_DEFAULT_CHUNK    65536u
#define FILE_XFER_MIN_CHUNK        4096u
#define FILE_XFER_MAX_CHUNK        65536u
#define FILE_XFER_DEFAULT_SEG      (4u * 1024u * 1024u)
#define FILE_XFER_MIN_SEG          (256u * 1024u)
#define FILE_XFER_MAX_SEG          (32u * 1024u * 1024u)
#define FILE_XFER_HTTP_DEFAULT_SEG (16u * 1024u * 1024u)
#define FILE_XFER_HTTP_MIN_SEG     (1u * 1024u * 1024u)
#define FILE_XFER_HTTP_MAX_SEG     (32u * 1024u * 1024u)
#define FILE_XFER_DEFAULT_WINDOW   16u
#define FILE_XFER_IDLE_MS          30000ULL
#define FILE_XFER_ACK_DELAY_MS     200ULL
#define FILE_XFER_MAX_INFLIGHT_SEG 2
#define FILE_XFER_SEG_HASH_CAP     4u

typedef enum {
    FILE_DIR_PUT = 1,
    FILE_DIR_GET = 2,
} file_xfer_dir_t;

typedef struct {
    bool     valid;
    uint32_t seg_idx;
    uint64_t offset;
    uint32_t len;
    bool     eof;
    char     sha256[65];
} pending_seg_hash_t;

typedef struct {
    bool            in_use;
    file_xfer_dir_t dir;
    bool            http_bridge;
    bool            http_batch_in_flight;

    char            xfer_id[32];
    char            resume_id[33];
    uint32_t        stream_id;
    uint64_t        channel_id;

    char              final_path[1024];
    file_put_handle_t put_h;
    FILE             *fp;

    uint64_t        expected_size;
    bool            has_expected_size;
    uint64_t        file_size;
    uint64_t        src_mtime_ms;
    uint64_t        bytes_done;
    uint64_t        confirmed_offset;
    uint32_t        file_mode;
    bool            has_mode;
    bool            overwrite;

    /* Logical segment verification state */
    uint32_t        segment_size;
    uint32_t        cur_seg_idx;
    uint32_t        rx_seg_idx;
    uint64_t        cur_seg_start;
    uint32_t        cur_seg_bytes;
    opslet_sha256_t seg_sha_ctx;
    uint32_t        next_seg_idx;
    int64_t         last_acked_seg_idx;
    pending_seg_hash_t pending_hashes[FILE_XFER_SEG_HASH_CAP];
    pending_seg_hash_t completed_segs[FILE_XFER_SEG_HASH_CAP];

    /* Sliding window & cumulative ACK state */
    uint32_t        chunk_size;
    uint32_t        window;
    uint32_t        ack_interval;
    uint32_t        next_seq;
    int64_t         last_acked_seq;
    uint32_t        unacked_chunks;
    uint32_t        last_rx_seq;
    uint64_t        last_rx_ms;
    bool            eof_sent;
    bool            eof_received;
    uint32_t        eof_seq;
    bool            eof_acked;
    uint64_t        last_active_ms;

    uint8_t        *io_buf;
} file_xfer_slot_t;

typedef struct {
    bool     in_use;
    bool     http_upload;
    bool     http_seg_busy;
    char     resume_id[33];
    char     final_path[1024];
    char     tmp_name[1152]; /* POSIX: tmp_base; Windows: full tmp_path */
    uint64_t expected_size;
    bool     has_expected_size;
    uint64_t src_mtime_ms;
    uint32_t file_mode;
    bool     has_mode;
    bool     overwrite;
    uint32_t segment_size;
    uint64_t confirmed_offset;
    uint64_t expires_at_ms;
} file_xfer_resume_t;

typedef struct {
    const opslet_config_t *cfg;
    file_xfer_slot_t       slots[FILE_XFER_POOL_CAP];
    file_xfer_resume_t     resumes[FILE_XFER_RESUME_MAX];
    uint32_t               http_direct_active;
    uint32_t               next_xfer_num;
    uint64_t               last_idle_check_ms;
    size_t                 http_get_rr_cursor;
} file_xfer_state_t;

static file_xfer_state_t g_fx;

static uint64_t get_resume_ttl_ms(void) {
    uint32_t sec = (g_fx.cfg != NULL && g_fx.cfg->xfer_resume_ttl_sec >= 60u)
                       ? g_fx.cfg->xfer_resume_ttl_sec
                       : OPSLET_DEFAULT_XFER_RESUME_TTL_SEC;
    return (uint64_t) sec * 1000ULL;
}

static uint32_t get_resume_cap(void) {
    uint32_t cap = (g_fx.cfg != NULL && g_fx.cfg->xfer_resume_cap >= 1u)
                       ? g_fx.cfg->xfer_resume_cap
                       : OPSLET_DEFAULT_XFER_RESUME_CAP;
    return (cap > FILE_XFER_RESUME_MAX) ? FILE_XFER_RESUME_MAX : cap;
}

static uint32_t get_max_window(void) {
    uint32_t mw = (g_fx.cfg != NULL && g_fx.cfg->xfer_max_window >= 1u)
                      ? g_fx.cfg->xfer_max_window
                      : OPSLET_DEFAULT_XFER_MAX_WINDOW;
    return (mw > 32u) ? 32u : mw;
}

static void generate_resume_id(char out[33]) {
    uint8_t rnd[16];
    if (pal_random_bytes(rnd, sizeof(rnd)) != 0) {
        uint64_t t1 = pal_time_ms();
        uint64_t t2 = pal_wall_time_ms() ^ ((uint64_t) g_fx.next_xfer_num << 32);
        memcpy(rnd, &t1, 8u);
        memcpy(rnd + 8, &t2, 8u);
    }
    opslet_sec_hex_encode(rnd, sizeof(rnd), out);
}

int file_xfer_make_tmp_path(const char *final_path, const char *tag,
                            char *out_tmp, size_t out_cap) {
    return opslet_path_make_sibling_tmp(final_path, "opslet", tag, out_tmp, out_cap) == 0 ? 0 : -1;
}

FILE *file_xfer_open_tmp_file(const char *tmp_path) {
    return pal_file_open_excl(tmp_path);
}

int file_xfer_atomic_publish(const char *tmp_path, const char *final_path, bool overwrite) {
    int rc = pal_file_atomic_publish(tmp_path, final_path, overwrite);
    if (rc == PAL_PUBLISH_OK) {
        return OPSLET_ERR_OK;
    }
    if (rc == PAL_PUBLISH_EXISTS) {
        return OPSLET_ERR_CONFLICT;
    }
    if (errno == EACCES || errno == EROFS || errno == EPERM) {
        return OPSLET_ERR_FORBIDDEN;
    }
    return OPSLET_ERR_INTERNAL_ERROR;
}

static bool xfer_paths_equal(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
#ifdef _WIN32
    while (*a != '\0' && *b != '\0') {
        char ca = (*a == '/') ? '\\' : (char) tolower((unsigned char) *a);
        char cb = (*b == '/') ? '\\' : (char) tolower((unsigned char) *b);
        if (ca != cb) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
#else
    return strcmp(a, b) == 0;
#endif
}

#ifndef _WIN32
static int file_xfer_open_dir_under_root(const char *root_real, const char *parent_dir) {
    size_t root_len;
    const char *rel;
    int root_flags = O_RDONLY | O_DIRECTORY;
    int step_flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW;
    int cur_fd;

#ifdef O_CLOEXEC
    root_flags |= O_CLOEXEC;
    step_flags |= O_CLOEXEC;
#endif
    if (root_real == NULL || root_real[0] == '\0' || parent_dir == NULL) {
        errno = EINVAL;
        return -1;
    }
    root_len = strlen(root_real);
    while (root_len > 1u && root_real[root_len - 1u] == '/') {
        root_len--;
    }
    if (root_len == 1u && root_real[0] == '/') {
        if (parent_dir[0] != '/') {
            errno = EACCES;
            return -1;
        }
        rel = parent_dir + 1;
    } else {
        if (strncmp(parent_dir, root_real, root_len) != 0) {
            errno = EACCES;
            return -1;
        }
        if (parent_dir[root_len] == '\0') {
            rel = "";
        } else if (parent_dir[root_len] == '/') {
            rel = parent_dir + root_len + 1u;
        } else {
            errno = EACCES;
            return -1;
        }
    }

    do {
        cur_fd = open(root_real, root_flags);
    } while (cur_fd < 0 && errno == EINTR);
    if (cur_fd < 0) {
        return -1;
    }

    while (*rel != '\0') {
        const char *slash;
        size_t seg_len;
        char seg[256];
        int next_fd;

        while (*rel == '/') {
            rel++;
        }
        if (*rel == '\0') {
            break;
        }
        slash = strchr(rel, '/');
        seg_len = (slash != NULL) ? (size_t) (slash - rel) : strlen(rel);
        if (seg_len == 0u || seg_len >= sizeof(seg) ||
            (seg_len == 1u && rel[0] == '.') ||
            (seg_len == 2u && rel[0] == '.' && rel[1] == '.')) {
            close(cur_fd);
            errno = EACCES;
            return -1;
        }
        memcpy(seg, rel, seg_len);
        seg[seg_len] = '\0';

        do {
            next_fd = openat(cur_fd, seg, step_flags);
        } while (next_fd < 0 && errno == EINTR);
        if (next_fd < 0) {
            int saved = errno;
#if defined(EMLINK)
            if (saved == EMLINK) {
                saved = ELOOP;
            }
#endif
#if defined(EFTYPE)
            if (saved == EFTYPE) {
                saved = ELOOP;
            }
#endif
            if (saved == ENOTDIR) {
                struct stat st;
                if (fstatat(cur_fd, seg, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
                    S_ISLNK(st.st_mode)) {
                    saved = ELOOP;
                }
            }
            close(cur_fd);
            errno = saved;
            return -1;
        }
        close(cur_fd);
        cur_fd = next_fd;
        rel = (slash != NULL) ? (slash + 1) : (rel + seg_len);
    }

    return cur_fd;
}

static int file_xfer_open_parent_dir(const opslet_config_t *cfg, const char *final_path,
                                     char *leaf_out, size_t leaf_cap) {
    const char *slash = strrchr(final_path, '/');
    const char *leaf;
    char parent_dir[1024];
    char resolved_parent[1024];
    const char *open_dir;
    int open_flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW;

    if (slash == NULL) {
        opslet_snprintf(parent_dir, sizeof(parent_dir), "%s", ".");
        leaf = final_path;
    } else if (slash == final_path) {
        opslet_snprintf(parent_dir, sizeof(parent_dir), "%s", "/");
        leaf = slash + 1;
    } else {
        size_t dlen = (size_t) (slash - final_path);
        if (dlen >= sizeof(parent_dir)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(parent_dir, final_path, dlen);
        parent_dir[dlen] = '\0';
        leaf = slash + 1;
    }

    if (leaf[0] == '\0' || strcmp(leaf, ".") == 0 || strcmp(leaf, "..") == 0 ||
        strlen(leaf) >= leaf_cap) {
        errno = EINVAL;
        return -1;
    }
    memcpy(leaf_out, leaf, strlen(leaf) + 1u);

    if (cfg != NULL && cfg->root_dir_real[0] != '\0') {
        return file_xfer_open_dir_under_root(cfg->root_dir_real, parent_dir);
    }
    open_dir = parent_dir;
    if (pal_path_realpath(parent_dir, resolved_parent, sizeof(resolved_parent)) == 0) {
        open_dir = resolved_parent;
    }
#ifdef O_CLOEXEC
    open_flags |= O_CLOEXEC;
#endif
    return open(open_dir, open_flags);
}

static uint64_t file_xfer_stat_mtime_ms(const struct stat *st) {
    if (st == NULL) {
        return 0u;
    }
#if defined(__APPLE__)
    if (st->st_mtimespec.tv_sec < 0) {
        return 0u;
    }
    return (uint64_t) st->st_mtimespec.tv_sec * 1000ULL +
           (uint64_t) (st->st_mtimespec.tv_nsec / 1000000L);
#elif (defined(_POSIX_C_SOURCE) && _POSIX_C_SOURCE >= 200809L) || defined(__linux__)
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
#endif

FILE *file_xfer_open_read_reg(const opslet_config_t *cfg, const char *final_path,
                              uint64_t *out_size, uint32_t *out_mode,
                              uint64_t *out_mtime_ms) {
    if (final_path == NULL || final_path[0] == '\0') {
        errno = EINVAL;
        return NULL;
    }

#ifndef _WIN32
    if (cfg != NULL && cfg->root_dir_real[0] != '\0') {
        size_t root_len = strlen(cfg->root_dir_real);
        size_t path_len = strlen(final_path);
        char leaf[256];
        int dirfd;
        int oflags = O_RDONLY | O_NONBLOCK;
        int fd;
        int fl;
        int rc;
        struct stat st;
        FILE *fp;

        while (root_len > 1u && cfg->root_dir_real[root_len - 1u] == '/') {
            root_len--;
        }
        while (path_len > 1u && final_path[path_len - 1u] == '/') {
            path_len--;
        }
        if (path_len == root_len && strncmp(final_path, cfg->root_dir_real, root_len) == 0) {
            errno = EISDIR;
            return NULL;
        }

        dirfd = file_xfer_open_parent_dir(cfg, final_path, leaf, sizeof(leaf));
        if (dirfd < 0) {
            return NULL;
        }

#ifdef O_CLOEXEC
        oflags |= O_CLOEXEC;
#endif
#ifdef O_NOCTTY
        oflags |= O_NOCTTY;
#endif
#ifdef O_NOFOLLOW
        oflags |= O_NOFOLLOW;
#endif
        do {
            fd = openat(dirfd, leaf, oflags);
        } while (fd < 0 && errno == EINTR);
        {
            int saved = errno;
            close(dirfd);
            if (fd < 0) {
#if defined(EMLINK)
                if (saved == EMLINK) {
                    saved = ELOOP;
                }
#endif
#if defined(EFTYPE)
                if (saved == EFTYPE) {
                    saved = ELOOP;
                }
#endif
                errno = saved;
                return NULL;
            }
        }

        do {
            rc = fstat(fd, &st);
        } while (rc != 0 && errno == EINTR);
        if (rc != 0) {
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
            *out_mtime_ms = file_xfer_stat_mtime_ms(&st);
        }
        return fp;
    }
#endif

    return pal_file_open_read_reg_ex(final_path,
                                     (cfg == NULL || cfg->root_dir_real[0] == '\0'),
                                     out_size, out_mode, out_mtime_ms);
}

int file_xfer_put_open(const opslet_config_t *cfg, const char *final_path,
                       const char *tag, bool overwrite,
                       file_put_handle_t *out, int *out_err_code) {
    if (out_err_code != NULL) {
        *out_err_code = OPSLET_ERR_INTERNAL_ERROR;
    }
    if (out == NULL || final_path == NULL || final_path[0] == '\0' || tag == NULL) {
        if (out_err_code != NULL) *out_err_code = OPSLET_ERR_BAD_REQUEST;
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (strlen(final_path) >= sizeof(out->final_path)) {
        if (out_err_code != NULL) *out_err_code = OPSLET_ERR_BAD_REQUEST;
        return -1;
    }
    memcpy(out->final_path, final_path, strlen(final_path) + 1u);

#ifndef _WIN32
    out->dirfd = -1;
    out->dirfd_open = false;
    {
        int fd_flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW;
        int dirfd;
        int fd;
        struct stat st;
        int n;

        dirfd = file_xfer_open_parent_dir(cfg, final_path, out->final_base, sizeof(out->final_base));
        if (dirfd < 0) {
            if (out_err_code != NULL) {
                *out_err_code = (errno == ELOOP || errno == EACCES || errno == EPERM)
                                    ? OPSLET_ERR_FORBIDDEN
                                    : (errno == ENOENT || errno == ENOTDIR)
                                          ? OPSLET_ERR_NOT_FOUND
                                          : (errno == EINVAL || errno == ENAMETOOLONG)
                                                ? OPSLET_ERR_BAD_REQUEST
                                                : OPSLET_ERR_INTERNAL_ERROR;
            }
            return -1;
        }

        n = opslet_snprintf(out->tmp_base, sizeof(out->tmp_base), ".%s.opslet.%s.tmp", out->final_base, tag);
        if (n <= 0 || (size_t) n >= sizeof(out->tmp_base)) {
            close(dirfd);
            if (out_err_code != NULL) *out_err_code = OPSLET_ERR_BAD_REQUEST;
            return -1;
        }

        if (fstatat(dirfd, out->final_base, &st, AT_SYMLINK_NOFOLLOW) == 0) {
            if (S_ISDIR(st.st_mode)) {
                close(dirfd);
                if (out_err_code != NULL) *out_err_code = OPSLET_ERR_BAD_REQUEST;
                errno = EISDIR;
                return -1;
            }
            if (!overwrite) {
                close(dirfd);
                if (out_err_code != NULL) *out_err_code = OPSLET_ERR_CONFLICT;
                errno = EEXIST;
                return -1;
            }
        }

#ifdef O_CLOEXEC
        fd_flags |= O_CLOEXEC;
#endif
        fd = openat(dirfd, out->tmp_base, fd_flags, 0600);
        if (fd < 0) {
            int saved = errno;
            close(dirfd);
            errno = saved;
            if (out_err_code != NULL) {
                *out_err_code = (saved == EACCES || saved == EROFS || saved == ELOOP)
                                    ? OPSLET_ERR_FORBIDDEN
                                    : (saved == ENOENT || saved == ENOTDIR)
                                          ? OPSLET_ERR_NOT_FOUND
                                          : (saved == ENAMETOOLONG)
                                                ? OPSLET_ERR_BAD_REQUEST
                                                : OPSLET_ERR_INTERNAL_ERROR;
            }
            return -1;
        }

        out->fp = fdopen(fd, "wb");
        if (out->fp == NULL) {
            int saved = errno;
            close(fd);
            (void) unlinkat(dirfd, out->tmp_base, 0);
            close(dirfd);
            errno = saved;
            if (out_err_code != NULL) *out_err_code = OPSLET_ERR_INTERNAL_ERROR;
            return -1;
        }
        out->dirfd = dirfd;
        out->dirfd_open = true;
        return 0;
    }
#else
    (void) cfg;
    {
        pal_stat_t lst;
        if (pal_path_stat(final_path, false, &lst) == 0) {
            if (lst.is_dir) {
                if (out_err_code != NULL) *out_err_code = OPSLET_ERR_BAD_REQUEST;
                errno = EISDIR;
                return -1;
            }
            if (!overwrite) {
                if (out_err_code != NULL) *out_err_code = OPSLET_ERR_CONFLICT;
                errno = EEXIST;
                return -1;
            }
        }
    }
    if (file_xfer_make_tmp_path(final_path, tag, out->tmp_path, sizeof(out->tmp_path)) != 0) {
        if (out_err_code != NULL) *out_err_code = OPSLET_ERR_BAD_REQUEST;
        return -1;
    }
    out->fp = file_xfer_open_tmp_file(out->tmp_path);
    if (out->fp == NULL) {
        if (out_err_code != NULL) {
            *out_err_code = (errno == EACCES || errno == EROFS)
                                ? OPSLET_ERR_FORBIDDEN
                                : (errno == ENOENT || errno == ENOTDIR)
                                      ? OPSLET_ERR_NOT_FOUND
                                      : OPSLET_ERR_INTERNAL_ERROR;
        }
        return -1;
    }
    return 0;
#endif
}

int file_xfer_put_reopen(const opslet_config_t *cfg, const char *final_path,
                         const char *tmp_name_or_path, uint64_t confirmed_offset,
                         file_put_handle_t *out, int *out_err_code) {
    uint64_t cur_size = 0u;

    if (out_err_code != NULL) {
        *out_err_code = OPSLET_ERR_INTERNAL_ERROR;
    }
    if (out == NULL || final_path == NULL || final_path[0] == '\0' ||
        tmp_name_or_path == NULL || tmp_name_or_path[0] == '\0') {
        if (out_err_code != NULL) *out_err_code = OPSLET_ERR_BAD_REQUEST;
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (strlen(final_path) >= sizeof(out->final_path)) {
        if (out_err_code != NULL) *out_err_code = OPSLET_ERR_BAD_REQUEST;
        return -1;
    }
    memcpy(out->final_path, final_path, strlen(final_path) + 1u);

#ifndef _WIN32
    out->dirfd = -1;
    out->dirfd_open = false;
    {
        int fd_flags = O_RDWR | O_NOFOLLOW;
        int dirfd;
        int fd;
        struct stat st;

        if (strlen(tmp_name_or_path) >= sizeof(out->tmp_base) ||
            strchr(tmp_name_or_path, '/') != NULL) {
            if (out_err_code != NULL) *out_err_code = OPSLET_ERR_BAD_REQUEST;
            return -1;
        }
        memcpy(out->tmp_base, tmp_name_or_path, strlen(tmp_name_or_path) + 1u);

        dirfd = file_xfer_open_parent_dir(cfg, final_path, out->final_base, sizeof(out->final_base));
        if (dirfd < 0) {
            if (out_err_code != NULL) {
                *out_err_code = (errno == ELOOP || errno == EACCES || errno == EPERM)
                                    ? OPSLET_ERR_FORBIDDEN
                                    : OPSLET_ERR_NOT_FOUND;
            }
            return -1;
        }
#ifdef O_CLOEXEC
        fd_flags |= O_CLOEXEC;
#endif
        fd = openat(dirfd, out->tmp_base, fd_flags);
        if (fd < 0) {
            int saved = errno;
            close(dirfd);
            errno = saved;
            if (out_err_code != NULL) {
                *out_err_code = (saved == ENOENT) ? OPSLET_ERR_NOT_FOUND : OPSLET_ERR_INTERNAL_ERROR;
            }
            return -1;
        }
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            close(dirfd);
            if (out_err_code != NULL) *out_err_code = OPSLET_ERR_CONFLICT;
            return -1;
        }
        cur_size = (st.st_size >= 0) ? (uint64_t) st.st_size : 0u;
        if (cur_size < confirmed_offset) {
            close(fd);
            close(dirfd);
            if (out_err_code != NULL) *out_err_code = OPSLET_ERR_CONFLICT;
            return -1;
        }
        out->fp = fdopen(fd, "r+b");
        if (out->fp == NULL) {
            close(fd);
            close(dirfd);
            return -1;
        }
        if (pal_file_truncate(out->fp, confirmed_offset) != 0) {
            fclose(out->fp);
            out->fp = NULL;
            close(dirfd);
            return -1;
        }
        out->dirfd = dirfd;
        out->dirfd_open = true;
        return 0;
    }
#else
    if (cfg != NULL && cfg->root_dir_real[0] != '\0') {
        char recheck[1024];
        if (opslet_path_check_root(cfg, final_path, true, recheck, sizeof(recheck)) != OPSLET_ERR_OK) {
            if (out_err_code != NULL) *out_err_code = OPSLET_ERR_FORBIDDEN;
            return -1;
        }
    }
    if (strlen(tmp_name_or_path) >= sizeof(out->tmp_path)) {
        if (out_err_code != NULL) *out_err_code = OPSLET_ERR_BAD_REQUEST;
        return -1;
    }
    memcpy(out->tmp_path, tmp_name_or_path, strlen(tmp_name_or_path) + 1u);
    out->fp = pal_file_open_rw_existing(out->tmp_path);
    if (out->fp == NULL) {
        if (out_err_code != NULL) {
            *out_err_code = (errno == ENOENT) ? OPSLET_ERR_NOT_FOUND : OPSLET_ERR_INTERNAL_ERROR;
        }
        return -1;
    }
    if (pal_file_stat_fp(out->fp, &cur_size, NULL) != 0 || cur_size < confirmed_offset) {
        fclose(out->fp);
        out->fp = NULL;
        if (out_err_code != NULL) *out_err_code = OPSLET_ERR_CONFLICT;
        return -1;
    }
    if (pal_file_truncate(out->fp, confirmed_offset) != 0) {
        fclose(out->fp);
        out->fp = NULL;
        return -1;
    }
    return 0;
#endif
}

int file_xfer_put_publish(const opslet_config_t *cfg, file_put_handle_t *h,
                          bool has_mode, uint32_t mode, bool overwrite) {
    if (h == NULL || h->fp == NULL) {
        return OPSLET_ERR_INTERNAL_ERROR;
    }
    if (fflush(h->fp) != 0) {
        return OPSLET_ERR_INTERNAL_ERROR;
    }

#ifndef _WIN32
    (void) cfg;
    if (has_mode) {
        (void) fchmod(fileno(h->fp), (mode_t) (mode & 07777u));
    }
    if (fclose(h->fp) != 0) {
        h->fp = NULL;
        return OPSLET_ERR_INTERNAL_ERROR;
    }
    h->fp = NULL;

    if (!h->dirfd_open || h->dirfd < 0) {
        return OPSLET_ERR_INTERNAL_ERROR;
    }

    if (overwrite) {
        if (renameat(h->dirfd, h->tmp_base, h->dirfd, h->final_base) == 0) {
            h->tmp_base[0] = '\0';
            return OPSLET_ERR_OK;
        }
    } else {
#if defined(__linux__) && defined(SYS_renameat2)
        if (syscall(SYS_renameat2, h->dirfd, h->tmp_base, h->dirfd, h->final_base,
                    (unsigned int) RENAME_NOREPLACE) == 0) {
            h->tmp_base[0] = '\0';
            return OPSLET_ERR_OK;
        }
        if (errno == EEXIST) {
            return OPSLET_ERR_CONFLICT;
        }
        if (errno != ENOSYS && errno != EINVAL && errno != EOPNOTSUPP) {
            return (errno == EACCES || errno == EROFS || errno == EPERM)
                       ? OPSLET_ERR_FORBIDDEN
                       : OPSLET_ERR_INTERNAL_ERROR;
        }
#endif
        if (linkat(h->dirfd, h->tmp_base, h->dirfd, h->final_base, 0) == 0) {
            (void) unlinkat(h->dirfd, h->tmp_base, 0);
            h->tmp_base[0] = '\0';
            return OPSLET_ERR_OK;
        }
        if (errno == EEXIST) {
            return OPSLET_ERR_CONFLICT;
        }
        if (errno == EPERM || errno == EOPNOTSUPP ||
#ifdef ENOTSUP
            errno == ENOTSUP ||
#endif
            errno == EXDEV || errno == EMLINK) {
            struct stat st;
            if (fstatat(h->dirfd, h->final_base, &st, AT_SYMLINK_NOFOLLOW) == 0) {
                return OPSLET_ERR_CONFLICT;
            }
            if (renameat(h->dirfd, h->tmp_base, h->dirfd, h->final_base) == 0) {
                h->tmp_base[0] = '\0';
                return OPSLET_ERR_OK;
            }
        }
    }

    if (errno == EEXIST) {
        return OPSLET_ERR_CONFLICT;
    }
    if (errno == EACCES || errno == EROFS || errno == EPERM) {
        return OPSLET_ERR_FORBIDDEN;
    }
    return OPSLET_ERR_INTERNAL_ERROR;
#else
    if (fclose(h->fp) != 0) {
        h->fp = NULL;
        return OPSLET_ERR_INTERNAL_ERROR;
    }
    h->fp = NULL;

    if (cfg != NULL && cfg->root_dir_real[0] != '\0') {
        char recheck[1024];
        int prc = opslet_path_check_root(cfg, h->final_path, true, recheck, sizeof(recheck));
        if (prc != OPSLET_ERR_OK) {
            return OPSLET_ERR_FORBIDDEN;
        }
    }
    if (has_mode) {
        (void) pal_file_chmod(h->tmp_path, mode);
    }
    {
        int pub_rc = file_xfer_atomic_publish(h->tmp_path, h->final_path, overwrite);
        if (pub_rc == OPSLET_ERR_OK) {
            h->tmp_path[0] = '\0';
        }
        return pub_rc;
    }
#endif
}

void file_xfer_put_cleanup(file_put_handle_t *h, bool remove_tmp) {
    if (h == NULL) {
        return;
    }
    if (h->fp != NULL) {
        fclose(h->fp);
        h->fp = NULL;
    }
#ifndef _WIN32
    if (remove_tmp && h->dirfd_open && h->dirfd >= 0 && h->tmp_base[0] != '\0') {
        (void) unlinkat(h->dirfd, h->tmp_base, 0);
    }
    h->tmp_base[0] = '\0';
    if (h->dirfd_open && h->dirfd >= 0) {
        close(h->dirfd);
    }
    h->dirfd = -1;
    h->dirfd_open = false;
#else
    if (remove_tmp && h->tmp_path[0] != '\0') {
        (void) pal_file_remove(h->tmp_path);
    }
    h->tmp_path[0] = '\0';
#endif
}

static void resume_remove_tmp_disk(const file_xfer_resume_t *r) {
    if (r == NULL || !r->in_use || r->tmp_name[0] == '\0') {
        return;
    }
#ifndef _WIN32
    {
        char leaf[256];
        int dirfd = file_xfer_open_parent_dir(g_fx.cfg, r->final_path, leaf, sizeof(leaf));
        if (dirfd >= 0) {
            (void) unlinkat(dirfd, r->tmp_name, 0);
            close(dirfd);
        }
    }
#else
    {
        char check_path[1024];
        if (opslet_path_check_root(g_fx.cfg, r->final_path, true,
                                   check_path, sizeof(check_path)) == OPSLET_ERR_OK) {
            (void) pal_file_remove(r->tmp_name);
        }
    }
#endif
}

static void resume_delete_entry(file_xfer_resume_t *r, bool unlink_tmp) {
    if (r == NULL || !r->in_use) {
        return;
    }
    if (unlink_tmp) {
        resume_remove_tmp_disk(r);
    }
    memset(r, 0, sizeof(*r));
}

static file_xfer_resume_t *resume_find_by_id(const char *resume_id) {
    uint32_t i;
    uint32_t cap = get_resume_cap();
    if (resume_id == NULL || resume_id[0] == '\0') {
        return NULL;
    }
    for (i = 0u; i < cap; i++) {
        if (g_fx.resumes[i].in_use && strcmp(g_fx.resumes[i].resume_id, resume_id) == 0) {
            return &g_fx.resumes[i];
        }
    }
    return NULL;
}

static file_xfer_resume_t *resume_find_by_path(const char *final_path) {
    uint32_t i;
    uint32_t cap = get_resume_cap();
    if (final_path == NULL || final_path[0] == '\0') {
        return NULL;
    }
    for (i = 0u; i < cap; i++) {
        if (g_fx.resumes[i].in_use && xfer_paths_equal(g_fx.resumes[i].final_path, final_path)) {
            return &g_fx.resumes[i];
        }
    }
    return NULL;
}

static file_xfer_resume_t *resume_peek_slot(void) {
    uint32_t i;
    uint32_t cap = get_resume_cap();
    file_xfer_resume_t *oldest = NULL;

    for (i = 0u; i < cap; i++) {
        if (!g_fx.resumes[i].in_use) {
            return &g_fx.resumes[i];
        }
        if (!g_fx.resumes[i].http_seg_busy) {
            if (oldest == NULL || g_fx.resumes[i].expires_at_ms < oldest->expires_at_ms) {
                oldest = &g_fx.resumes[i];
            }
        }
    }
    return oldest;
}

static file_xfer_resume_t *resume_alloc_slot(uint64_t now_ms) {
    file_xfer_resume_t *slot = resume_peek_slot();
    (void) now_ms;
    if (slot != NULL && slot->in_use) {
        OPSLET_LOGW("file", "evicting oldest suspended upload resume_id=%s offset=%llu",
                    slot->resume_id, (unsigned long long) slot->confirmed_offset);
        resume_delete_entry(slot, true);
    }
    return slot;
}

static void resume_gc_expired(uint64_t now_ms) {
    uint32_t i;
    uint32_t cap = get_resume_cap();
    for (i = 0u; i < cap; i++) {
        file_xfer_resume_t *r = &g_fx.resumes[i];
        if (r->in_use && !r->http_seg_busy && now_ms >= r->expires_at_ms) {
            OPSLET_LOGI("file", "expired suspended upload resume_id=%s offset=%llu",
                        r->resume_id, (unsigned long long) r->confirmed_offset);
            resume_delete_entry(r, true);
        }
    }
}

static void slot_close_and_release(file_xfer_slot_t *s, bool remove_tmp) {
    if (s == NULL || !s->in_use) {
        return;
    }
    if (s->dir == FILE_DIR_PUT) {
        file_xfer_put_cleanup(&s->put_h, remove_tmp);
        s->fp = NULL;
    } else if (s->fp != NULL) {
        fclose(s->fp);
        s->fp = NULL;
    }
    free(s->io_buf);
    memset(s, 0, sizeof(*s));
}

/* Suspend an interrupted PUT slot: truncate .tmp to confirmed_offset, close
 * handles without unlinking, and store metadata in the resume table. */
static void slot_suspend_put(file_xfer_slot_t *s) {
    uint64_t now_ms;
    file_xfer_resume_t *r;
    const char *tmp_str;

    if (s == NULL || !s->in_use || s->dir != FILE_DIR_PUT) {
        return;
    }

#ifndef _WIN32
    tmp_str = s->put_h.tmp_base;
#else
    tmp_str = s->put_h.tmp_path;
#endif

    if (s->put_h.fp == NULL || tmp_str[0] == '\0' || s->resume_id[0] == '\0') {
        slot_close_and_release(s, true);
        return;
    }

    if (pal_file_truncate(s->put_h.fp, s->confirmed_offset) != 0) {
        slot_close_and_release(s, true);
        return;
    }

    now_ms = pal_time_ms();
    r = resume_find_by_id(s->resume_id);
    if (r == NULL) {
        r = resume_alloc_slot(now_ms);
    }
    if (r == NULL) {
        slot_close_and_release(s, true);
        return;
    }

    memset(r, 0, sizeof(*r));
    r->in_use = true;
    r->http_upload = false;
    r->http_seg_busy = false;
    opslet_snprintf(r->resume_id, sizeof(r->resume_id), "%s", s->resume_id);
    opslet_snprintf(r->final_path, sizeof(r->final_path), "%s", s->final_path);
    opslet_snprintf(r->tmp_name, sizeof(r->tmp_name), "%s", tmp_str);
    r->expected_size = s->expected_size;
    r->has_expected_size = s->has_expected_size;
    r->src_mtime_ms = s->src_mtime_ms;
    r->file_mode = s->file_mode;
    r->has_mode = s->has_mode;
    r->overwrite = s->overwrite;
    r->segment_size = s->segment_size;
    r->confirmed_offset = s->confirmed_offset;
    r->expires_at_ms = now_ms + get_resume_ttl_ms();

    OPSLET_LOGI("file", "suspended upload xfer_id=%s resume_id=%s confirmed_offset=%llu",
                s->xfer_id, r->resume_id, (unsigned long long) r->confirmed_offset);

    slot_close_and_release(s, false);
}

int file_xfer_init(const opslet_config_t *cfg) {
    memset(&g_fx, 0, sizeof(g_fx));
    g_fx.cfg = cfg;
    g_fx.next_xfer_num = 2000u;
    g_fx.last_idle_check_ms = pal_time_ms();
    return 0;
}

uint32_t file_xfer_active_count(void) {
    uint32_t count = g_fx.http_direct_active;
    size_t i;
    for (i = 0; i < FILE_XFER_POOL_CAP; i++) {
        if (g_fx.slots[i].in_use) {
            count++;
        }
    }
    return count;
}

/* Include uncommitted direct-HTTP segmented upload sessions in the resume table
 * (even between PUT segments when http_seg_busy is false) so non-forced reload
 * will not delete in-progress upload temp files. */
uint32_t file_xfer_reload_busy_count(void) {
    uint32_t count = file_xfer_active_count();
    uint32_t rcap = get_resume_cap();
    size_t i;
    for (i = 0u; i < (size_t) rcap; i++) {
        if (g_fx.resumes[i].in_use && g_fx.resumes[i].http_upload &&
            !g_fx.resumes[i].http_seg_busy) {
            count++;
        }
    }
    return count;
}

bool file_xfer_channel_has_active(uint64_t ch_id) {
    size_t i;
    if (ch_id == 0u) {
        return false;
    }
    for (i = 0; i < FILE_XFER_POOL_CAP; i++) {
        if (g_fx.slots[i].in_use && !g_fx.slots[i].http_bridge &&
            g_fx.slots[i].channel_id == ch_id) {
            return true;
        }
    }
    return false;
}

bool file_xfer_http_slot_acquire(void) {
    uint32_t limit = (g_fx.cfg != NULL) ? g_fx.cfg->max_xfers : 2u;
    if (file_xfer_active_count() >= limit) {
        return false;
    }
    g_fx.http_direct_active++;
    return true;
}

void file_xfer_http_slot_release(void) {
    if (g_fx.http_direct_active > 0u) {
        g_fx.http_direct_active--;
    }
}

bool file_xfer_put_path_in_use(const char *final_path) {
    size_t i;
    uint32_t rcap = get_resume_cap();
    if (final_path == NULL || final_path[0] == '\0') {
        return false;
    }
    for (i = 0u; i < FILE_XFER_POOL_CAP; i++) {
        if (g_fx.slots[i].in_use && g_fx.slots[i].dir == FILE_DIR_PUT &&
            xfer_paths_equal(g_fx.slots[i].final_path, final_path)) {
            return true;
        }
    }
    for (i = 0u; i < rcap; i++) {
        if (g_fx.resumes[i].in_use && g_fx.resumes[i].http_seg_busy &&
            xfer_paths_equal(g_fx.resumes[i].final_path, final_path)) {
            return true;
        }
    }
    return false;
}

static file_xfer_slot_t *alloc_slot(void) {
    uint32_t limit = (g_fx.cfg != NULL) ? g_fx.cfg->max_xfers : 2u;
    size_t i;

    if (file_xfer_active_count() >= limit) {
        return NULL;
    }
    for (i = 0; i < FILE_XFER_POOL_CAP; i++) {
        if (!g_fx.slots[i].in_use) {
            return &g_fx.slots[i];
        }
    }
    return NULL;
}

static file_xfer_slot_t *find_by_stream(uint32_t stream_id) {
    size_t i;
    if (stream_id == 0u) {
        return NULL;
    }
    for (i = 0; i < FILE_XFER_POOL_CAP; i++) {
        if (g_fx.slots[i].in_use && g_fx.slots[i].stream_id == stream_id) {
            return &g_fx.slots[i];
        }
    }
    return NULL;
}

static file_xfer_slot_t *find_by_xfer_id(const char *xfer_id) {
    size_t i;
    if (xfer_id == NULL || xfer_id[0] == '\0') {
        return NULL;
    }
    for (i = 0; i < FILE_XFER_POOL_CAP; i++) {
        if (g_fx.slots[i].in_use && strcmp(g_fx.slots[i].xfer_id, xfer_id) == 0) {
            return &g_fx.slots[i];
        }
    }
    return NULL;
}

static uint32_t clamp_chunk_size(uint32_t v) {
    if (v == 0u) {
        return FILE_XFER_DEFAULT_CHUNK;
    }
    if (v < FILE_XFER_MIN_CHUNK) {
        return FILE_XFER_MIN_CHUNK;
    }
    if (v > FILE_XFER_MAX_CHUNK) {
        return FILE_XFER_MAX_CHUNK;
    }
    return v;
}

static uint32_t clamp_segment_size(uint32_t v, uint32_t chunk_size) {
    uint32_t seg = (v == 0u) ? FILE_XFER_DEFAULT_SEG : v;
    if (seg < FILE_XFER_MIN_SEG) {
        seg = FILE_XFER_MIN_SEG;
    }
    if (seg > FILE_XFER_MAX_SEG) {
        seg = FILE_XFER_MAX_SEG;
    }
    if (chunk_size > 0u) {
        uint32_t rem = seg % chunk_size;
        if (rem != 0u) {
            uint32_t up = seg + (chunk_size - rem);
            seg = (up <= FILE_XFER_MAX_SEG) ? up : (seg - rem);
        }
        if (seg < chunk_size) {
            seg = chunk_size;
        }
    }
    return seg;
}

static uint32_t clamp_http_segment_size(uint32_t v) {
    if (v == 0u) {
        return FILE_XFER_HTTP_DEFAULT_SEG;
    }
    if (v < FILE_XFER_HTTP_MIN_SEG) {
        return FILE_XFER_HTTP_MIN_SEG;
    }
    if (v > FILE_XFER_HTTP_MAX_SEG) {
        return FILE_XFER_HTTP_MAX_SEG;
    }
    return v;
}

static uint32_t clamp_window(uint32_t req_win) {
    uint32_t max_w = get_max_window();
    uint32_t w = (req_win == 0u) ? max_w : req_win;
    if (w < 1u) {
        w = 1u;
    }
    if (w > max_w) {
        w = max_w;
    }
    return w;
}

static uint32_t compute_ack_interval(uint32_t window) {
    uint32_t iv = window / 2u;
    return (iv < 1u) ? 1u : iv;
}

static void send_abort_event(uint64_t ch_id, const char *xfer_id, uint32_t stream_id,
                             int err_code, const char *reason) {
    opslet_jbuf_t jb;
    char *data;

    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"xfer_id\":");
    (void) opslet_jbuf_append_json_cstr(&jb, xfer_id);
    (void) opslet_jbuf_append_cstr(&jb, ",\"stream_id\":");
    (void) opslet_jbuf_append_u64(&jb, stream_id);
    if (err_code != 0) {
        (void) opslet_jbuf_append_cstr(&jb, ",\"code\":");
        (void) opslet_jbuf_append_i64(&jb, err_code);
    }
    (void) opslet_jbuf_append_cstr(&jb, ",\"reason\":");
    (void) opslet_jbuf_append_json_cstr(&jb, reason != NULL ? reason : "aborted");
    (void) opslet_jbuf_append_char(&jb, '}');

    data = opslet_jbuf_detach(&jb, NULL);
    if (data != NULL) {
        OPSLET_LOGW("file", "aborted xfer_id=%s stream=%u code=%d reason=%s",
                    xfer_id != NULL ? xfer_id : "-", (unsigned) stream_id,
                    err_code, reason != NULL ? reason : "aborted");
        (void) dispatcher_send_event(ch_id, "file.abort", data);
        free(data);
    }
}

static void send_done_event(uint64_t ch_id, const char *xfer_id, uint32_t stream_id,
                            uint64_t size, uint64_t mtime_ms) {
    char data[256];
    if (mtime_ms > 0u) {
        opslet_snprintf(data, sizeof(data),
                 "{\"xfer_id\":\"%s\",\"stream_id\":%u,\"size\":%llu,\"mtime_ms\":%llu}",
                 xfer_id, (unsigned) stream_id,
                 (unsigned long long) size, (unsigned long long) mtime_ms);
    } else {
        opslet_snprintf(data, sizeof(data),
                 "{\"xfer_id\":\"%s\",\"stream_id\":%u,\"size\":%llu}",
                 xfer_id, (unsigned) stream_id, (unsigned long long) size);
    }
    OPSLET_LOGI("file", "completed xfer_id=%s stream=%u size=%llu",
                xfer_id != NULL ? xfer_id : "-", (unsigned) stream_id,
                (unsigned long long) size);
    (void) dispatcher_send_event(ch_id, "file.done", data);
}

static void send_seg_hash_event(uint64_t ch_id, const char *xfer_id, uint32_t stream_id,
                                uint32_t seg_idx, uint64_t offset, uint32_t len,
                                const char sha256_hex[65], bool eof) {
    char data[320];
    opslet_snprintf(data, sizeof(data),
             "{\"xfer_id\":\"%s\",\"stream_id\":%u,\"seg_idx\":%u,"
             "\"offset\":%llu,\"len\":%u,\"sha256\":\"%s\",\"eof\":%s}",
             xfer_id, (unsigned) stream_id, (unsigned) seg_idx,
             (unsigned long long) offset, (unsigned) len,
             sha256_hex, eof ? "true" : "false");
    (void) dispatcher_send_event(ch_id, "file.seg.hash", data);
}

static void send_seg_ack_event(uint64_t ch_id, const char *xfer_id, uint32_t stream_id,
                               uint32_t seg_idx, uint64_t confirmed_offset) {
    char data[224];
    opslet_snprintf(data, sizeof(data),
             "{\"xfer_id\":\"%s\",\"stream_id\":%u,\"seg_idx\":%u,\"confirmed_offset\":%llu}",
             xfer_id, (unsigned) stream_id, (unsigned) seg_idx,
             (unsigned long long) confirmed_offset);
    (void) dispatcher_send_event(ch_id, "file.seg.ack", data);
}

static void send_ack_frame(uint64_t ch_id, uint32_t stream_id, uint32_t seq, uint8_t flags) {
    opslet_frame_hdr_t hdr;
    hdr.ver = OPSLET_PROTO_VER;
    hdr.flags = flags;
    hdr.kind = (uint8_t) OPSLET_KIND_FILE_ACK;
    hdr.stream_id = stream_id;
    hdr.seq = seq;
    hdr.len = 0u;
    (void) transport_mgr_send_frame(ch_id, &hdr, NULL);
}

/* =========================================================================
 * Direct HTTP segmented upload session API (shares resume table + TTL GC)
 * ========================================================================= */

int file_xfer_http_upload_init(const char *req_path, bool has_size, uint64_t size,
                               uint64_t mtime_ms, bool has_mode, uint32_t mode,
                               bool overwrite, uint32_t seg_size_req,
                               const char *resume_id_in,
                               char out_upload_id[33], uint64_t *out_offset,
                               uint32_t *out_seg_size,
                               char *out_err_msg, size_t err_cap) {
    char final_path[1024];
    uint64_t now_ms = pal_time_ms();
    int prc;

    if (out_err_msg != NULL && err_cap > 0u) {
        out_err_msg[0] = '\0';
    }
    if (req_path == NULL || req_path[0] == '\0' || out_upload_id == NULL ||
        out_offset == NULL || out_seg_size == NULL) {
        if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "invalid upload init params");
        return OPSLET_ERR_BAD_REQUEST;
    }

    resume_gc_expired(now_ms);

    prc = opslet_path_check_root(g_fx.cfg, req_path, true, final_path, sizeof(final_path));
    if (prc != OPSLET_ERR_OK) {
        if (out_err_msg != NULL) {
            opslet_snprintf(out_err_msg, err_cap, "%s",
                     prc == OPSLET_ERR_FORBIDDEN ? "path escapes root_dir" : "invalid path");
        }
        return prc;
    }

    if (has_mode) {
#if OPSLET_ENABLE_EXEC
        const uint32_t max_mode = 07777u;
#else
        const uint32_t max_mode = 0777u;
#endif
        if (mode == 0u) {
            has_mode = false;
        } else if (mode > max_mode) {
            if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "invalid file mode");
            return OPSLET_ERR_BAD_REQUEST;
        }
    }

    if (has_size && g_fx.cfg != NULL && g_fx.cfg->max_file_size > 0u && size > g_fx.cfg->max_file_size) {
        if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "file exceeds max_file_size");
        return OPSLET_ERR_BAD_REQUEST;
    }

    if (resume_id_in != NULL && resume_id_in[0] != '\0') {
        file_xfer_resume_t *r = resume_find_by_id(resume_id_in);
        if (r == NULL || !r->http_upload) {
            if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "resume session not found");
            return OPSLET_ERR_CONFLICT;
        }
        if (r->http_seg_busy) {
            if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "upload segment in progress");
            return OPSLET_ERR_CONFLICT;
        }
        if (!xfer_paths_equal(r->final_path, final_path) ||
            r->has_expected_size != has_size ||
            (has_size && r->expected_size != size) ||
            (r->src_mtime_ms > 0u && r->src_mtime_ms != mtime_ms)) {
            if (out_err_msg != NULL) {
                opslet_snprintf(out_err_msg, err_cap, "%s", "resume metadata mismatch");
            }
            return OPSLET_ERR_CONFLICT;
        }
        /* Validate temp file still exists and truncate to confirmed_offset */
        {
            file_put_handle_t check_h;
            int oerr = OPSLET_ERR_INTERNAL_ERROR;
            if (file_xfer_put_reopen(g_fx.cfg, r->final_path, r->tmp_name,
                                     r->confirmed_offset, &check_h, &oerr) != 0) {
                resume_delete_entry(r, true);
                if (out_err_msg != NULL) {
                    opslet_snprintf(out_err_msg, err_cap, "%s", "resume temp file unavailable");
                }
                return OPSLET_ERR_CONFLICT;
            }
            file_xfer_put_cleanup(&check_h, false);
        }
        r->expires_at_ms = now_ms + get_resume_ttl_ms();
        opslet_snprintf(out_upload_id, 33u, "%s", r->resume_id);
        *out_offset = r->confirmed_offset;
        *out_seg_size = r->segment_size;
        return OPSLET_ERR_OK;
    }

    {
        pal_stat_t lst;
        if (pal_path_stat(final_path, false, &lst) == 0) {
            if (lst.is_dir) {
                if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "target path is a directory");
                return OPSLET_ERR_BAD_REQUEST;
            }
            if (!overwrite) {
                if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "file already exists");
                return OPSLET_ERR_CONFLICT;
            }
        }
    }

    if (file_xfer_put_path_in_use(final_path)) {
        if (out_err_msg != NULL) {
            opslet_snprintf(out_err_msg, err_cap, "%s", "concurrent upload to same path in progress");
        }
        return OPSLET_ERR_CONFLICT;
    }

    {
        file_xfer_resume_t *old_r = resume_find_by_path(final_path);
        file_xfer_resume_t *r;
        file_put_handle_t put_h;
        char rid[33];
        char tag[32];
        int open_err = OPSLET_ERR_INTERNAL_ERROR;
        uint32_t seg_sz = clamp_http_segment_size(seg_size_req);

        if (old_r != NULL && !overwrite) {
            if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "upload already pending for path");
            return OPSLET_ERR_CONFLICT;
        }
        if (old_r == NULL && resume_peek_slot() == NULL) {
            if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "max upload sessions reached");
            return OPSLET_ERR_BUSY;
        }
        generate_resume_id(rid);
        g_fx.next_xfer_num++;
        opslet_snprintf(tag, sizeof(tag), "hu-%u-%.8s", (unsigned) g_fx.next_xfer_num, rid);
        if (file_xfer_put_open(g_fx.cfg, final_path, tag, overwrite, &put_h, &open_err) != 0) {
            if (out_err_msg != NULL) {
                opslet_snprintf(out_err_msg, err_cap, "%s",
                         open_err == OPSLET_ERR_CONFLICT ? "file already exists" :
                         open_err == OPSLET_ERR_FORBIDDEN ? "permission denied" :
                         open_err == OPSLET_ERR_BAD_REQUEST ? "invalid path" :
                                                              "failed to open temp file");
            }
            return open_err;
        }

        if (old_r != NULL) {
            resume_delete_entry(old_r, true);
        }
        r = resume_alloc_slot(now_ms);
        if (r == NULL) {
            file_xfer_put_cleanup(&put_h, true);
            if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "max upload sessions reached");
            return OPSLET_ERR_BUSY;
        }

        memset(r, 0, sizeof(*r));
        r->in_use = true;
        r->http_upload = true;
        r->http_seg_busy = false;
        opslet_snprintf(r->resume_id, sizeof(r->resume_id), "%s", rid);
        opslet_snprintf(r->final_path, sizeof(r->final_path), "%s", final_path);
#ifndef _WIN32
        opslet_snprintf(r->tmp_name, sizeof(r->tmp_name), "%s", put_h.tmp_base);
#else
        opslet_snprintf(r->tmp_name, sizeof(r->tmp_name), "%s", put_h.tmp_path);
#endif
        r->expected_size = has_size ? size : 0u;
        r->has_expected_size = has_size;
        r->src_mtime_ms = mtime_ms;
        r->file_mode = mode;
        r->has_mode = has_mode;
        r->overwrite = overwrite;
        r->segment_size = seg_sz;
        r->confirmed_offset = 0u;
        r->expires_at_ms = now_ms + get_resume_ttl_ms();

        /* Close handle between HTTP segment PUTs while keeping .tmp on disk */
        file_xfer_put_cleanup(&put_h, false);

        opslet_snprintf(out_upload_id, 33u, "%s", r->resume_id);
        *out_offset = 0u;
        *out_seg_size = seg_sz;
        OPSLET_LOGI("file", "http upload init upload_id=%s size=%llu seg_size=%u",
                    r->resume_id, (unsigned long long) size, (unsigned) seg_sz);
        return OPSLET_ERR_OK;
    }
}

int file_xfer_http_upload_begin_seg(const char *upload_id, uint64_t offset,
                                    bool has_seg_len, uint64_t seg_len,
                                    file_put_handle_t *out_h,
                                    uint64_t *out_confirmed_offset,
                                    uint32_t *out_seg_size,
                                    bool *out_has_expected_size,
                                    uint64_t *out_expected_size,
                                    char *out_err_msg, size_t err_cap) {
    file_xfer_resume_t *r;
    int open_err = OPSLET_ERR_INTERNAL_ERROR;

    if (out_err_msg != NULL && err_cap > 0u) {
        out_err_msg[0] = '\0';
    }
    if (out_confirmed_offset != NULL) *out_confirmed_offset = 0u;
    if (out_seg_size != NULL) *out_seg_size = 0u;
    if (out_has_expected_size != NULL) *out_has_expected_size = false;
    if (out_expected_size != NULL) *out_expected_size = 0u;

    resume_gc_expired(pal_time_ms());

    r = resume_find_by_id(upload_id);
    if (r == NULL || !r->http_upload) {
        if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "upload session not found");
        return OPSLET_ERR_NOT_FOUND;
    }
    if (out_confirmed_offset != NULL) *out_confirmed_offset = r->confirmed_offset;
    if (out_seg_size != NULL) *out_seg_size = r->segment_size;
    if (out_has_expected_size != NULL) *out_has_expected_size = r->has_expected_size;
    if (out_expected_size != NULL) *out_expected_size = r->has_expected_size ? r->expected_size : 0u;

    if (r->http_seg_busy) {
        if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "upload segment already in flight");
        return OPSLET_ERR_CONFLICT;
    }
    if (offset != r->confirmed_offset) {
        if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "offset mismatch");
        return OPSLET_ERR_CONFLICT;
    }
    if (has_seg_len) {
        if (seg_len == 0u || seg_len > (uint64_t) r->segment_size ||
            (r->has_expected_size &&
             (seg_len > r->expected_size || r->confirmed_offset > r->expected_size - seg_len))) {
            if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "invalid segment length");
            return OPSLET_ERR_BAD_REQUEST;
        }
        if (g_fx.cfg != NULL && g_fx.cfg->max_file_size > 0u &&
            (seg_len > g_fx.cfg->max_file_size ||
             r->confirmed_offset > g_fx.cfg->max_file_size - seg_len)) {
            if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "file exceeds max_file_size");
            return OPSLET_ERR_BAD_REQUEST;
        }
    }
    if (!file_xfer_http_slot_acquire()) {
        if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "max concurrent file transfers reached");
        return OPSLET_ERR_BUSY;
    }
    if (file_xfer_put_reopen(g_fx.cfg, r->final_path, r->tmp_name,
                             r->confirmed_offset, out_h, &open_err) != 0) {
        file_xfer_http_slot_release();
        if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "failed to reopen temp file");
        return open_err;
    }
    r->http_seg_busy = true;
    r->expires_at_ms = pal_time_ms() + get_resume_ttl_ms();
    return OPSLET_ERR_OK;
}

int file_xfer_http_upload_end_seg(const char *upload_id, file_put_handle_t *h,
                                  bool success, uint64_t new_confirmed_offset) {
    file_xfer_resume_t *r = resume_find_by_id(upload_id);
    bool io_ok = success;
    if (h != NULL && h->fp != NULL) {
        if (io_ok) {
            if (fflush(h->fp) != 0) {
                io_ok = false;
            }
        }
        if (!io_ok && r != NULL) {
            (void) pal_file_truncate(h->fp, r->confirmed_offset);
        }
        if (fclose(h->fp) != 0) {
            io_ok = false;
        }
        h->fp = NULL;
    }
    file_xfer_put_cleanup(h, r == NULL);
    if (r != NULL) {
        if (io_ok) {
            r->confirmed_offset = new_confirmed_offset;
        }
        r->http_seg_busy = false;
        r->expires_at_ms = pal_time_ms() + get_resume_ttl_ms();
    }
    file_xfer_http_slot_release();
    return io_ok ? 0 : -1;
}

int file_xfer_http_upload_commit(const char *upload_id, uint64_t final_size,
                                 bool has_mtime, uint64_t final_mtime_ms,
                                 uint64_t *out_size,
                                 char *out_err_msg, size_t err_cap) {
    file_xfer_resume_t *r;
    file_put_handle_t h;
    int open_err = OPSLET_ERR_INTERNAL_ERROR;
    int pub_rc;

    if (out_err_msg != NULL && err_cap > 0u) {
        out_err_msg[0] = '\0';
    }
    resume_gc_expired(pal_time_ms());

    r = resume_find_by_id(upload_id);
    if (r == NULL || !r->http_upload) {
        if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "upload session not found");
        return OPSLET_ERR_NOT_FOUND;
    }
    if (r->http_seg_busy) {
        if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "upload segment still in flight");
        return OPSLET_ERR_CONFLICT;
    }
    if (r->confirmed_offset != final_size ||
        (r->has_expected_size && final_size != r->expected_size)) {
        if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "upload size mismatch");
        return OPSLET_ERR_CHECKSUM_MISMATCH;
    }
    if (has_mtime && r->src_mtime_ms > 0u && final_mtime_ms != r->src_mtime_ms) {
        resume_delete_entry(r, true);
        if (out_err_msg != NULL) {
            opslet_snprintf(out_err_msg, err_cap, "%s", "source file modified during transfer");
        }
        return OPSLET_ERR_CONFLICT;
    }
    if (file_xfer_put_reopen(g_fx.cfg, r->final_path, r->tmp_name,
                             r->confirmed_offset, &h, &open_err) != 0) {
        resume_delete_entry(r, true);
        if (out_err_msg != NULL) opslet_snprintf(out_err_msg, err_cap, "%s", "temp file missing on commit");
        return OPSLET_ERR_INTERNAL_ERROR;
    }
    pub_rc = file_xfer_put_publish(g_fx.cfg, &h, r->has_mode, r->file_mode, r->overwrite);
    file_xfer_put_cleanup(&h, pub_rc != OPSLET_ERR_OK);
    if (pub_rc != OPSLET_ERR_OK) {
        resume_delete_entry(r, true);
        if (out_err_msg != NULL) {
            opslet_snprintf(out_err_msg, err_cap, "%s",
                     pub_rc == OPSLET_ERR_CONFLICT ? "file already exists" :
                     pub_rc == OPSLET_ERR_FORBIDDEN ? "permission denied" :
                                                      "atomic rename failed");
        }
        return pub_rc;
    }
    if (out_size != NULL) {
        *out_size = r->confirmed_offset;
    }
    OPSLET_LOGI("file", "http upload committed upload_id=%s size=%llu",
                r->resume_id, (unsigned long long) r->confirmed_offset);
    resume_delete_entry(r, false);
    return OPSLET_ERR_OK;
}

int file_xfer_http_upload_abort(const char *upload_id) {
    file_xfer_resume_t *r = resume_find_by_id(upload_id);
    if (r == NULL || !r->http_upload) {
        return OPSLET_ERR_NOT_FOUND;
    }
    if (r->http_seg_busy) {
        return OPSLET_ERR_CONFLICT;
    }
    OPSLET_LOGI("file", "http upload aborted upload_id=%s", r->resume_id);
    resume_delete_entry(r, true);
    return OPSLET_ERR_OK;
}

/* =========================================================================
 * Streaming GET pump (WS / MQTT): logical segment hashing + mtime check
 * ========================================================================= */

static void pump_get_slot(file_xfer_slot_t *s, uint64_t now_ms) {
    if (s == NULL || !s->in_use || s->dir != FILE_DIR_GET || s->http_bridge || s->eof_sent) {
        return;
    }

    while (!s->eof_sent &&
           ((int64_t) s->next_seq - s->last_acked_seq) <= (int64_t) s->window &&
           ((int64_t) s->next_seg_idx - s->last_acked_seg_idx) <= FILE_XFER_MAX_INFLIGHT_SEG &&
           transport_mgr_can_write(s->channel_id)) {
        size_t nread = 0u;
        bool is_eof = false;
        opslet_frame_hdr_t hdr;

        if (s->file_size > s->bytes_done) {
            uint64_t file_rem = s->file_size - s->bytes_done;
            uint32_t seg_rem = s->segment_size - s->cur_seg_bytes;
            size_t want = (size_t) s->chunk_size;
            if ((uint64_t) want > file_rem) {
                want = (size_t) file_rem;
            }
            if (want > (size_t) seg_rem) {
                want = (size_t) seg_rem;
            }
            if (want > 0u) {
                nread = fread(s->io_buf, 1, want, s->fp);
                if (ferror(s->fp)) {
                    send_abort_event(s->channel_id, s->xfer_id, s->stream_id,
                                     OPSLET_ERR_INTERNAL_ERROR, "file read error");
                    slot_close_and_release(s, false);
                    return;
                }
                if (nread < want && s->bytes_done + (uint64_t) nread < s->file_size) {
                    send_abort_event(s->channel_id, s->xfer_id, s->stream_id,
                                     OPSLET_ERR_CONFLICT, "source file truncated during transfer");
                    slot_close_and_release(s, false);
                    return;
                }
                if (nread > 0u) {
                    opslet_sha256_update(&s->seg_sha_ctx, s->io_buf, nread);
                    s->cur_seg_bytes += (uint32_t) nread;
                    s->bytes_done += (uint64_t) nread;
                }
            }
            if (s->bytes_done >= s->file_size) {
                is_eof = true;
            }
        } else {
            is_eof = true;
        }

        if (is_eof) {
            uint64_t end_size = 0u;
            uint64_t end_mtime = 0u;
            if (pal_file_stat_fp(s->fp, &end_size, &end_mtime) == 0) {
                if (end_size != s->file_size ||
                    (s->src_mtime_ms > 0u && end_mtime > 0u && end_mtime != s->src_mtime_ms)) {
                    send_abort_event(s->channel_id, s->xfer_id, s->stream_id,
                                     OPSLET_ERR_CONFLICT, "source file modified during transfer");
                    slot_close_and_release(s, false);
                    return;
                }
            }
        }

        hdr.ver = OPSLET_PROTO_VER;
        hdr.flags = is_eof ? OPSLET_FLAG_EOF : 0u;
        hdr.kind = (uint8_t) OPSLET_KIND_FILE_CHUNK;
        hdr.stream_id = s->stream_id;
        hdr.seq = s->next_seq;
        hdr.len = (uint32_t) nread;

        if (transport_mgr_send_frame(s->channel_id, &hdr, nread > 0u ? s->io_buf : NULL) != 0) {
            slot_close_and_release(s, false);
            return;
        }

        s->next_seq++;
        s->last_active_ms = now_ms;

        if (is_eof || s->cur_seg_bytes >= s->segment_size) {
            char seg_sha[65];
            opslet_sha256_final_hex(&s->seg_sha_ctx, seg_sha);
            send_seg_hash_event(s->channel_id, s->xfer_id, s->stream_id,
                                s->next_seg_idx, s->cur_seg_start, s->cur_seg_bytes,
                                seg_sha, is_eof);
            s->next_seg_idx++;
            s->cur_seg_start += (uint64_t) s->cur_seg_bytes;
            s->cur_seg_bytes = 0u;
            opslet_sha256_init(&s->seg_sha_ctx);
        }

        if (is_eof) {
            s->eof_sent = true;
        }
    }
}

/* =========================================================================
 * Streaming PUT segment verification & finalization
 * ========================================================================= */

static pending_seg_hash_t *find_pending_seg_hash(file_xfer_slot_t *s, uint32_t seg_idx) {
    size_t i;
    for (i = 0u; i < FILE_XFER_SEG_HASH_CAP; i++) {
        if (s->pending_hashes[i].valid && s->pending_hashes[i].seg_idx == seg_idx) {
            return &s->pending_hashes[i];
        }
    }
    return NULL;
}

static bool store_pending_seg_hash(file_xfer_slot_t *s, uint32_t seg_idx,
                                   uint64_t offset, uint32_t len, bool eof,
                                   const char sha256_hex[65]) {
    size_t i;
    pending_seg_hash_t *existing = find_pending_seg_hash(s, seg_idx);
    if (existing != NULL) {
        return true; /* Duplicate event ignored */
    }
    for (i = 0u; i < FILE_XFER_SEG_HASH_CAP; i++) {
        if (!s->pending_hashes[i].valid) {
            s->pending_hashes[i].valid = true;
            s->pending_hashes[i].seg_idx = seg_idx;
            s->pending_hashes[i].offset = offset;
            s->pending_hashes[i].len = len;
            s->pending_hashes[i].eof = eof;
            memcpy(s->pending_hashes[i].sha256, sha256_hex, 65u);
            return true;
        }
    }
    return false;
}

static int finalize_put_slot(file_xfer_slot_t *s, bool send_binary_ack, uint32_t eof_seq) {
    if (s->bytes_done != s->confirmed_offset ||
        (s->has_expected_size && s->confirmed_offset != s->expected_size)) {
        if (send_binary_ack) {
            send_ack_frame(s->channel_id, s->stream_id, eof_seq, OPSLET_FLAG_ERR);
        }
        send_abort_event(s->channel_id, s->xfer_id, s->stream_id,
                         OPSLET_ERR_CHECKSUM_MISMATCH, "size mismatch");
        slot_close_and_release(s, true);
        return -1;
    }

    if (s->put_h.fp == NULL || pal_file_truncate(s->put_h.fp, s->confirmed_offset) != 0) {
        if (send_binary_ack) {
            send_ack_frame(s->channel_id, s->stream_id, eof_seq, OPSLET_FLAG_ERR);
        }
        send_abort_event(s->channel_id, s->xfer_id, s->stream_id,
                         OPSLET_ERR_INTERNAL_ERROR, "disk truncate error");
        slot_close_and_release(s, true);
        return -1;
    }

    {
        int pub_rc = file_xfer_put_publish(g_fx.cfg, &s->put_h, s->has_mode, s->file_mode,
                                           s->overwrite);
        s->fp = s->put_h.fp;
        if (pub_rc != OPSLET_ERR_OK) {
            if (send_binary_ack) {
                send_ack_frame(s->channel_id, s->stream_id, eof_seq, OPSLET_FLAG_ERR);
            }
            send_abort_event(s->channel_id, s->xfer_id, s->stream_id, pub_rc,
                             pub_rc == OPSLET_ERR_CONFLICT
                                 ? "file already exists"
                                 : pub_rc == OPSLET_ERR_FORBIDDEN
                                       ? "permission denied"
                                       : "atomic rename failed");
            slot_close_and_release(s, true);
            return -1;
        }
    }

    if (send_binary_ack) {
        send_ack_frame(s->channel_id, s->stream_id, eof_seq,
                       (uint8_t) (OPSLET_FLAG_ACK | OPSLET_FLAG_EOF));
        s->unacked_chunks = 0u;
    }
    send_done_event(s->channel_id, s->xfer_id, s->stream_id, s->confirmed_offset, 0u);
    {
        file_xfer_resume_t *r = resume_find_by_id(s->resume_id);
        if (r != NULL) {
            resume_delete_entry(r, false);
        }
    }
    slot_close_and_release(s, false);
    return 0;
}

static pending_seg_hash_t *find_completed_seg(file_xfer_slot_t *s, uint32_t seg_idx) {
    size_t i;
    for (i = 0u; i < FILE_XFER_SEG_HASH_CAP; i++) {
        if (s->completed_segs[i].valid && s->completed_segs[i].seg_idx == seg_idx) {
            return &s->completed_segs[i];
        }
    }
    return NULL;
}

static bool store_completed_seg(file_xfer_slot_t *s, uint32_t seg_idx,
                                uint64_t offset, uint32_t len, bool eof,
                                const char sha256_hex[65]) {
    size_t i;
    if (find_completed_seg(s, seg_idx) != NULL) {
        return true;
    }
    for (i = 0u; i < FILE_XFER_SEG_HASH_CAP; i++) {
        if (!s->completed_segs[i].valid) {
            s->completed_segs[i].valid = true;
            s->completed_segs[i].seg_idx = seg_idx;
            s->completed_segs[i].offset = offset;
            s->completed_segs[i].len = len;
            s->completed_segs[i].eof = eof;
            memcpy(s->completed_segs[i].sha256, sha256_hex, 65u);
            return true;
        }
    }
    return false;
}

static void try_verify_put_segment(file_xfer_slot_t *s) {
    if (s == NULL || !s->in_use || s->dir != FILE_DIR_PUT || s->http_bridge) {
        return;
    }
    while (s->in_use) {
        pending_seg_hash_t *cs = find_completed_seg(s, s->cur_seg_idx);
        pending_seg_hash_t *ph = find_pending_seg_hash(s, s->cur_seg_idx);
        uint32_t done_seg_idx;
        bool is_eof;

        if (cs == NULL || ph == NULL) {
            return;
        }

        if (ph->offset != cs->offset || ph->len != cs->len || ph->eof != cs->eof) {
            send_ack_frame(s->channel_id, s->stream_id, s->last_rx_seq, OPSLET_FLAG_ERR);
            send_abort_event(s->channel_id, s->xfer_id, s->stream_id,
                             OPSLET_ERR_CHECKSUM_MISMATCH, "segment boundary mismatch");
            slot_suspend_put(s);
            return;
        }

        if (!opslet_sha256_equal_hex(cs->sha256, ph->sha256)) {
            send_ack_frame(s->channel_id, s->stream_id, s->last_rx_seq, OPSLET_FLAG_ERR);
            send_abort_event(s->channel_id, s->xfer_id, s->stream_id,
                             OPSLET_ERR_CHECKSUM_MISMATCH, "segment checksum mismatch");
            slot_suspend_put(s);
            return;
        }

        if (fflush(s->fp) != 0) {
            send_ack_frame(s->channel_id, s->stream_id, s->last_rx_seq, OPSLET_FLAG_ERR);
            send_abort_event(s->channel_id, s->xfer_id, s->stream_id,
                             OPSLET_ERR_INTERNAL_ERROR, "disk flush error");
            slot_suspend_put(s);
            return;
        }

        done_seg_idx = s->cur_seg_idx;
        is_eof = cs->eof;
        s->confirmed_offset = cs->offset + (uint64_t) cs->len;
        cs->valid = false;
        ph->valid = false;
        s->cur_seg_idx++;

        send_seg_ack_event(s->channel_id, s->xfer_id, s->stream_id,
                           done_seg_idx, s->confirmed_offset);

        if (is_eof) {
            (void) finalize_put_slot(s, true, s->eof_seq);
            return;
        }
        if (s->unacked_chunks > 0u) {
            send_ack_frame(s->channel_id, s->stream_id, s->last_rx_seq, OPSLET_FLAG_ACK);
            s->unacked_chunks = 0u;
        }
    }
}

/* =========================================================================
 * Control-plane handlers
 * ========================================================================= */

static bool file_xfer_json_rc_opt_ok(int rc) {
    return rc == OPSLET_OK || rc == OPSLET_E_NOT_FOUND;
}

static bool file_xfer_json_opt_ok(uint64_t ch_id, const opslet_envelope_t *env,
                                  bool send_resp, int rc, const char *field) {
    char msg[96];
    if (file_xfer_json_rc_opt_ok(rc)) {
        return true;
    }
    if (send_resp) {
        opslet_snprintf(msg, sizeof(msg), "invalid %s", field);
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_BAD_REQUEST, msg);
    }
    return false;
}

void file_xfer_handle_put_init(uint64_t ch_id, const opslet_envelope_t *env) {
    const char *dj = env->raw_data_json;
    size_t dlen = env->raw_data_len;
    char req_path[1024];
    char final_path[1024];
    char resume_id_in[64];
    uint64_t size_val = 0u;
    bool has_size = false;
    uint64_t mtime_val = 0u;
    uint32_t mode_val = 0u;
    bool has_mode = false;
    uint32_t chunk_req = FILE_XFER_DEFAULT_CHUNK;
    uint32_t seg_req = FILE_XFER_DEFAULT_SEG;
    uint32_t win_req = 0u;
    bool overwrite = true;
    int jrc;
    int prc;
    file_xfer_slot_t *s;
    char xfer_id[32];
    char resume_id[33];
    file_put_handle_t put_h;
    uint64_t start_offset = 0u;
    int open_err = OPSLET_ERR_INTERNAL_ERROR;
    uint32_t stream_id;
    transport_channel_t *ch;
    char resp_data[320];

    ch = transport_mgr_find_channel(ch_id);
    if (ch == NULL || (!ch->can_stream && !ch->use_http_xfer)) {
        (void) dispatcher_send_resp_err(
            ch_id, env->id, env->op, OPSLET_ERR_NOT_SUPPORTED,
            "chunked file transfer not supported on this channel; use /v1/file/upload/init");
        return;
    }

    resume_gc_expired(pal_time_ms());

    if (dj == NULL || dlen == 0u ||
        opslet_json_get_str(dj, dlen, "path", req_path, sizeof(req_path)) != OPSLET_OK ||
        req_path[0] == '\0') {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_BAD_REQUEST, "path is required");
        return;
    }

    prc = opslet_path_check_root(g_fx.cfg, req_path, true, final_path, sizeof(final_path));
    if (prc != OPSLET_ERR_OK) {
        if (prc == OPSLET_ERR_FORBIDDEN) {
            OPSLET_LOGW("file", "put rejected: path escapes root_dir channel=%llu",
                        (unsigned long long) ch_id);
        }
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op, prc,
                                        prc == OPSLET_ERR_FORBIDDEN
                                            ? "path escapes root_dir"
                                            : "parent directory not found");
        return;
    }

    jrc = opslet_json_get_u64(dj, dlen, "size", &size_val);
    if (!file_xfer_json_opt_ok(ch_id, env, true, jrc, "size")) {
        return;
    }
    if (jrc == OPSLET_OK) {
        has_size = true;
        if (g_fx.cfg != NULL && g_fx.cfg->max_file_size > 0u &&
            size_val > g_fx.cfg->max_file_size) {
            OPSLET_LOGW("file", "put rejected: exceeds max_file_size channel=%llu size=%llu max=%llu",
                        (unsigned long long) ch_id, (unsigned long long) size_val,
                        (unsigned long long) g_fx.cfg->max_file_size);
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                            OPSLET_ERR_BAD_REQUEST,
                                            "file exceeds max_file_size");
            return;
        }
    }
    jrc = opslet_json_get_u64(dj, dlen, "mtime_ms", &mtime_val);
    if (!file_xfer_json_opt_ok(ch_id, env, true, jrc, "mtime_ms")) {
        return;
    }
    jrc = opslet_json_get_u32(dj, dlen, "mode", &mode_val);
    if (!file_xfer_json_opt_ok(ch_id, env, true, jrc, "mode")) {
        return;
    }
    if (jrc == OPSLET_OK && mode_val != 0u) {
#if OPSLET_ENABLE_EXEC
        const uint32_t max_mode = 07777u;
#else
        const uint32_t max_mode = 0777u;
#endif
        if (mode_val > max_mode) {
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                            OPSLET_ERR_BAD_REQUEST, "invalid file mode");
            return;
        }
        has_mode = true;
    }
    jrc = opslet_json_get_u32(dj, dlen, "chunk_size", &chunk_req);
    if (!file_xfer_json_opt_ok(ch_id, env, true, jrc, "chunk_size")) {
        return;
    }
    jrc = opslet_json_get_u32(dj, dlen, "segment_size", &seg_req);
    if (!file_xfer_json_opt_ok(ch_id, env, true, jrc, "segment_size")) {
        return;
    }
    jrc = opslet_json_get_u32(dj, dlen, "window", &win_req);
    if (!file_xfer_json_opt_ok(ch_id, env, true, jrc, "window")) {
        return;
    }
    jrc = opslet_json_get_bool(dj, dlen, "overwrite", &overwrite);
    if (!file_xfer_json_opt_ok(ch_id, env, true, jrc, "overwrite")) {
        return;
    }

    resume_id_in[0] = '\0';
    jrc = opslet_json_get_str(dj, dlen, "resume_id", resume_id_in, sizeof(resume_id_in));
    if (!file_xfer_json_opt_ok(ch_id, env, true, jrc, "resume_id")) {
        return;
    }

    if (file_xfer_put_path_in_use(final_path)) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_CONFLICT,
                                        "concurrent upload to same path in progress");
        return;
    }

    s = alloc_slot();
    if (s == NULL) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_BUSY, "max concurrent file transfers reached");
        return;
    }

    if (resume_id_in[0] != '\0') {
        file_xfer_resume_t *r = resume_find_by_id(resume_id_in);
        if (r == NULL || r->http_upload) {
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                            OPSLET_ERR_CONFLICT, "resume session not found");
            return;
        }
        if (!xfer_paths_equal(r->final_path, final_path) ||
            r->has_expected_size != has_size ||
            (has_size && r->expected_size != size_val) ||
            (r->src_mtime_ms > 0u && r->src_mtime_ms != mtime_val)) {
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                            OPSLET_ERR_CONFLICT, "resume metadata mismatch");
            return;
        }
        if (file_xfer_put_reopen(g_fx.cfg, r->final_path, r->tmp_name,
                                 r->confirmed_offset, &put_h, &open_err) != 0) {
            resume_delete_entry(r, true);
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                            OPSLET_ERR_CONFLICT, "resume temp file unavailable");
            return;
        }
        start_offset = r->confirmed_offset;
        seg_req = r->segment_size;
        if (r->has_mode) {
            has_mode = true;
            mode_val = r->file_mode;
        }
        overwrite = r->overwrite;
        if (r->has_expected_size) {
            has_size = true;
            size_val = r->expected_size;
        }
        mtime_val = r->src_mtime_ms;
        opslet_snprintf(resume_id, sizeof(resume_id), "%s", r->resume_id);
        resume_delete_entry(r, false);
    } else {
        {
            pal_stat_t lst;
            if (pal_path_stat(final_path, false, &lst) == 0) {
                if (lst.is_dir) {
                    (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                                    OPSLET_ERR_BAD_REQUEST,
                                                    "target path is a directory");
                    return;
                }
                if (!overwrite) {
                    (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                                    OPSLET_ERR_CONFLICT, "file already exists");
                    return;
                }
            }
        }
        {
            file_xfer_resume_t *old_r = resume_find_by_path(final_path);
            char tmp_tag[32];
            if (old_r != NULL && !overwrite) {
                (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                                OPSLET_ERR_CONFLICT,
                                                "suspended upload exists for path");
                return;
            }
            generate_resume_id(resume_id);
            g_fx.next_xfer_num++;
            opslet_snprintf(tmp_tag, sizeof(tmp_tag), "x-%u-%.8s", (unsigned) g_fx.next_xfer_num, resume_id);
            if (file_xfer_put_open(g_fx.cfg, final_path, tmp_tag, overwrite,
                                   &put_h, &open_err) != 0) {
                const char *emsg = (open_err == OPSLET_ERR_CONFLICT) ? "file already exists" :
                                   (open_err == OPSLET_ERR_FORBIDDEN) ? "permission denied" :
                                   (open_err == OPSLET_ERR_BAD_REQUEST) ? "invalid path" :
                                                                          "failed to open temp file";
                (void) dispatcher_send_resp_err(ch_id, env->id, env->op, open_err, emsg);
                return;
            }
            if (old_r != NULL) {
                resume_delete_entry(old_r, true);
            }
        }
    }

    if (resume_id_in[0] != '\0') {
        g_fx.next_xfer_num++;
    }
    opslet_snprintf(xfer_id, sizeof(xfer_id), "x-%u", (unsigned) g_fx.next_xfer_num);
    stream_id = dispatcher_next_stream_id();

    memset(s, 0, sizeof(*s));
    s->in_use = true;
    s->dir = FILE_DIR_PUT;
    s->http_bridge = ch->use_http_xfer;
    opslet_snprintf(s->xfer_id, sizeof(s->xfer_id), "%s", xfer_id);
    opslet_snprintf(s->resume_id, sizeof(s->resume_id), "%s", resume_id);
    s->stream_id = stream_id;
    s->channel_id = ch_id;
    opslet_snprintf(s->final_path, sizeof(s->final_path), "%s", final_path);
    s->put_h = put_h;
    s->fp = s->put_h.fp;
    s->expected_size = size_val;
    s->has_expected_size = has_size;
    s->src_mtime_ms = mtime_val;
    s->bytes_done = start_offset;
    s->confirmed_offset = start_offset;
    s->file_mode = mode_val;
    s->has_mode = has_mode;
    s->overwrite = overwrite;
    s->chunk_size = clamp_chunk_size(chunk_req);
    if (resume_id_in[0] != '\0' && seg_req >= FILE_XFER_MIN_SEG && seg_req <= FILE_XFER_MAX_SEG) {
        s->segment_size = seg_req;
        if (s->chunk_size > s->segment_size) {
            s->chunk_size = s->segment_size;
        }
    } else {
        s->segment_size = clamp_segment_size(seg_req, s->chunk_size);
    }
    s->window = clamp_window(win_req);
    s->ack_interval = compute_ack_interval(s->window);
    {
        uint32_t init_seg = (uint32_t) (start_offset / (uint64_t) s->segment_size);
        s->cur_seg_idx = init_seg;
        s->rx_seg_idx = init_seg;
    }
    s->cur_seg_start = start_offset;
    s->cur_seg_bytes = 0u;
    opslet_sha256_init(&s->seg_sha_ctx);
    s->next_seq = 0u;
    s->last_acked_seq = -1;
    s->last_acked_seg_idx = -1;
    s->last_active_ms = pal_time_ms();

    opslet_snprintf(resp_data, sizeof(resp_data),
             "{\"xfer_id\":\"%s\",\"resume_id\":\"%s\",\"stream_id\":%u,"
             "\"offset\":%llu,\"chunk_size\":%u,\"segment_size\":%u,"
             "\"window\":%u,\"ack_interval\":%u}",
             s->xfer_id, s->resume_id, (unsigned) s->stream_id,
             (unsigned long long) start_offset,
             (unsigned) s->chunk_size, (unsigned) s->segment_size,
             (unsigned) s->window, (unsigned) s->ack_interval);
    OPSLET_LOGI("file", "put started xfer_id=%s resume_id=%s stream=%u proto=%s offset=%llu seg=%u win=%u",
                s->xfer_id, s->resume_id, (unsigned) s->stream_id,
                s->http_bridge ? "http" : "stream",
                (unsigned long long) start_offset,
                (unsigned) s->segment_size, (unsigned) s->window);
    (void) dispatcher_send_resp_ok(ch_id, env->id, env->op, resp_data);

    if (s->http_bridge && ch != NULL && ch->start_http_file_pull != NULL) {
        if (ch->start_http_file_pull(ch, s->xfer_id, s->stream_id,
                                     s->has_expected_size ? s->expected_size : 0u,
                                     start_offset, s->chunk_size) != 0) {
            send_abort_event(ch_id, s->xfer_id, s->stream_id,
                             OPSLET_ERR_INTERNAL_ERROR, "failed to start reverse HTTP file pull");
            slot_close_and_release(s, true);
        }
    }
}

void file_xfer_handle_get_init(uint64_t ch_id, const opslet_envelope_t *env) {
    const char *dj = env->raw_data_json;
    size_t dlen = env->raw_data_len;
    char req_path[1024];
    char final_path[1024];
    uint64_t req_offset = 0u;
    uint64_t expected_size = 0u;
    bool has_expected_size = false;
    uint64_t expected_mtime = 0u;
    uint32_t chunk_req = FILE_XFER_DEFAULT_CHUNK;
    uint32_t seg_req = FILE_XFER_DEFAULT_SEG;
    uint32_t win_req = 0u;
    uint64_t fsize = 0u;
    uint32_t fmode = 0u;
    uint64_t fmtime = 0u;
    int jrc;
    int prc;
    FILE *fp;
    uint8_t *io_buf;
    file_xfer_slot_t *s;
    uint32_t stream_id;
    transport_channel_t *ch;
    char resp_data[384];

    ch = transport_mgr_find_channel(ch_id);
    if (ch == NULL || (!ch->can_stream && !ch->use_http_xfer)) {
        (void) dispatcher_send_resp_err(
            ch_id, env->id, env->op, OPSLET_ERR_NOT_SUPPORTED,
            "chunked file transfer not supported on this channel; use /v1/file");
        return;
    }

    if (dj == NULL || dlen == 0u ||
        opslet_json_get_str(dj, dlen, "path", req_path, sizeof(req_path)) != OPSLET_OK ||
        req_path[0] == '\0') {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_BAD_REQUEST, "path is required");
        return;
    }

    prc = opslet_path_check_root(g_fx.cfg, req_path, false, final_path, sizeof(final_path));
    if (prc != OPSLET_ERR_OK) {
        if (prc == OPSLET_ERR_FORBIDDEN) {
            OPSLET_LOGW("file", "get rejected: path escapes root_dir channel=%llu",
                        (unsigned long long) ch_id);
        }
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op, prc,
                                        prc == OPSLET_ERR_FORBIDDEN
                                            ? "path escapes root_dir"
                                            : "file not found");
        return;
    }

    jrc = opslet_json_get_u64(dj, dlen, "offset", &req_offset);
    if (!file_xfer_json_opt_ok(ch_id, env, true, jrc, "offset")) {
        return;
    }
    jrc = opslet_json_get_u64(dj, dlen, "expected_size", &expected_size);
    if (!file_xfer_json_opt_ok(ch_id, env, true, jrc, "expected_size")) {
        return;
    }
    if (jrc == OPSLET_OK) {
        has_expected_size = true;
    }
    jrc = opslet_json_get_u64(dj, dlen, "expected_mtime_ms", &expected_mtime);
    if (!file_xfer_json_opt_ok(ch_id, env, true, jrc, "expected_mtime_ms")) {
        return;
    }
    jrc = opslet_json_get_u32(dj, dlen, "chunk_size", &chunk_req);
    if (!file_xfer_json_opt_ok(ch_id, env, true, jrc, "chunk_size")) {
        return;
    }
    jrc = opslet_json_get_u32(dj, dlen, "segment_size", &seg_req);
    if (!file_xfer_json_opt_ok(ch_id, env, true, jrc, "segment_size")) {
        return;
    }
    jrc = opslet_json_get_u32(dj, dlen, "window", &win_req);
    if (!file_xfer_json_opt_ok(ch_id, env, true, jrc, "window")) {
        return;
    }
    chunk_req = clamp_chunk_size(chunk_req);

    s = alloc_slot();
    if (s == NULL) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_BUSY, "max concurrent file transfers reached");
        return;
    }

    fp = file_xfer_open_read_reg(g_fx.cfg, final_path, &fsize, &fmode, &fmtime);
    if (fp == NULL) {
        if (errno == EISDIR || errno == EINVAL) {
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                            OPSLET_ERR_BAD_REQUEST, "path is not a regular file");
        } else if (errno == EACCES || errno == ELOOP) {
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                            OPSLET_ERR_FORBIDDEN, "permission denied");
        } else if (errno == ENOENT || errno == ENOTDIR) {
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                            OPSLET_ERR_NOT_FOUND, "file not found");
        } else {
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                            OPSLET_ERR_INTERNAL_ERROR, "failed to open file");
        }
        return;
    }

    if (req_offset > 0u) {
        if (req_offset > fsize ||
            !has_expected_size || expected_size != fsize ||
            (expected_mtime > 0u && fmtime > 0u && expected_mtime != fmtime)) {
            fclose(fp);
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                            OPSLET_ERR_CONFLICT,
                                            "source file changed; resume rejected");
            return;
        }
        if (pal_file_seek(fp, req_offset) != 0) {
            fclose(fp);
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                            OPSLET_ERR_INTERNAL_ERROR, "failed to seek file");
            return;
        }
    }

    io_buf = (uint8_t *) malloc(chunk_req);
    if (io_buf == NULL) {
        fclose(fp);
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        return;
    }

    g_fx.next_xfer_num++;
    stream_id = dispatcher_next_stream_id();

    memset(s, 0, sizeof(*s));
    s->in_use = true;
    s->dir = FILE_DIR_GET;
    s->http_bridge = ch->use_http_xfer;
    opslet_snprintf(s->xfer_id, sizeof(s->xfer_id), "x-%u", (unsigned) g_fx.next_xfer_num);
    s->stream_id = stream_id;
    s->channel_id = ch_id;
    opslet_snprintf(s->final_path, sizeof(s->final_path), "%s", final_path);
    s->fp = fp;
    s->file_size = fsize;
    s->src_mtime_ms = fmtime;
    s->bytes_done = req_offset;
    s->confirmed_offset = req_offset;
    s->file_mode = fmode;
    s->has_mode = true;
    s->chunk_size = chunk_req;
    s->segment_size = clamp_segment_size(seg_req, chunk_req);
    s->window = clamp_window(win_req);
    s->ack_interval = compute_ack_interval(s->window);
    {
        uint32_t init_seg = (uint32_t) (req_offset / (uint64_t) s->segment_size);
        s->cur_seg_idx = init_seg;
        s->next_seg_idx = init_seg;
        s->last_acked_seg_idx = (int64_t) init_seg - 1;
    }
    s->cur_seg_start = req_offset;
    s->cur_seg_bytes = 0u;
    opslet_sha256_init(&s->seg_sha_ctx);
    s->next_seq = 0u;
    s->last_acked_seq = -1;
    s->last_active_ms = pal_time_ms();
    s->io_buf = io_buf;

    opslet_snprintf(resp_data, sizeof(resp_data),
             "{\"xfer_id\":\"%s\",\"stream_id\":%u,\"size\":%llu,\"mtime_ms\":%llu,"
             "\"mode\":%u,\"offset\":%llu,\"chunk_size\":%u,\"segment_size\":%u,"
             "\"window\":%u,\"ack_interval\":%u}",
             s->xfer_id, (unsigned) s->stream_id, (unsigned long long) s->file_size,
             (unsigned long long) s->src_mtime_ms, (unsigned) s->file_mode,
             (unsigned long long) req_offset, (unsigned) s->chunk_size,
             (unsigned) s->segment_size, (unsigned) s->window, (unsigned) s->ack_interval);
    OPSLET_LOGI("file", "get started xfer_id=%s stream=%u proto=%s size=%llu offset=%llu seg=%u win=%u",
                s->xfer_id, (unsigned) s->stream_id,
                s->http_bridge ? "http" : "stream",
                (unsigned long long) s->file_size, (unsigned long long) req_offset,
                (unsigned) s->segment_size, (unsigned) s->window);
    (void) dispatcher_send_resp_ok(ch_id, env->id, env->op, resp_data);

    if (s->http_bridge && ch != NULL && ch->notify_http_file_get != NULL) {
        ch->notify_http_file_get(ch, s->stream_id);
    } else {
        pump_get_slot(s, s->last_active_ms);
    }
}

void file_xfer_handle_seg_hash(uint64_t ch_id, const opslet_envelope_t *env) {
    char xfer_id[64];
    uint32_t stream_id = 0u;
    uint32_t seg_idx = 0u;
    uint64_t offset = 0u;
    uint32_t len = 0u;
    bool eof = false;
    char sha_buf[128];
    file_xfer_slot_t *s = NULL;

    if (env == NULL || env->raw_data_json == NULL) {
        return;
    }
    xfer_id[0] = '\0';
    sha_buf[0] = '\0';
    if (!file_xfer_json_rc_opt_ok(opslet_json_get_str(env->raw_data_json, env->raw_data_len,
                                                      "xfer_id", xfer_id, sizeof(xfer_id))) ||
        !file_xfer_json_rc_opt_ok(opslet_json_get_u32(env->raw_data_json, env->raw_data_len,
                                                      "stream_id", &stream_id)) ||
        opslet_json_get_u32(env->raw_data_json, env->raw_data_len, "seg_idx", &seg_idx) != OPSLET_OK ||
        opslet_json_get_u64(env->raw_data_json, env->raw_data_len, "offset", &offset) != OPSLET_OK ||
        opslet_json_get_u32(env->raw_data_json, env->raw_data_len, "len", &len) != OPSLET_OK ||
        opslet_json_get_str(env->raw_data_json, env->raw_data_len, "sha256",
                            sha_buf, sizeof(sha_buf)) != OPSLET_OK ||
        !opslet_sha256_valid_hex(sha_buf) ||
        !file_xfer_json_rc_opt_ok(opslet_json_get_bool(env->raw_data_json, env->raw_data_len,
                                                       "eof", &eof))) {
        return;
    }

    if (stream_id != 0u) {
        s = find_by_stream(stream_id);
    }
    if (s == NULL && xfer_id[0] != '\0') {
        s = find_by_xfer_id(xfer_id);
    }
    if (s == NULL || s->dir != FILE_DIR_PUT || s->channel_id != ch_id || s->http_bridge) {
        return;
    }

    s->last_active_ms = pal_time_ms();
    if (seg_idx < s->cur_seg_idx) {
        /* Duplicate/redelivered QoS 1 event for already-verified segment; ignore cleanly */
        return;
    }
    if (!store_pending_seg_hash(s, seg_idx, offset, len, eof, sha_buf)) {
        send_ack_frame(ch_id, s->stream_id, s->last_rx_seq, OPSLET_FLAG_ERR);
        send_abort_event(ch_id, s->xfer_id, s->stream_id,
                         OPSLET_ERR_BAD_REQUEST, "too many pending segment hashes");
        slot_suspend_put(s);
        return;
    }
    try_verify_put_segment(s);
}

void file_xfer_handle_seg_ack(uint64_t ch_id, const opslet_envelope_t *env) {
    char xfer_id[64];
    uint32_t stream_id = 0u;
    uint32_t seg_idx = 0u;
    uint64_t conf_off = 0u;
    file_xfer_slot_t *s = NULL;
    uint64_t now_ms;

    if (env == NULL || env->raw_data_json == NULL) {
        return;
    }
    xfer_id[0] = '\0';
    if (!file_xfer_json_rc_opt_ok(opslet_json_get_str(env->raw_data_json, env->raw_data_len,
                                                      "xfer_id", xfer_id, sizeof(xfer_id))) ||
        !file_xfer_json_rc_opt_ok(opslet_json_get_u32(env->raw_data_json, env->raw_data_len,
                                                      "stream_id", &stream_id)) ||
        opslet_json_get_u32(env->raw_data_json, env->raw_data_len, "seg_idx", &seg_idx) != OPSLET_OK ||
        !file_xfer_json_rc_opt_ok(opslet_json_get_u64(env->raw_data_json, env->raw_data_len,
                                                      "confirmed_offset", &conf_off))) {
        return;
    }

    if (stream_id != 0u) {
        s = find_by_stream(stream_id);
    }
    if (s == NULL && xfer_id[0] != '\0') {
        s = find_by_xfer_id(xfer_id);
    }
    if (s == NULL || s->dir != FILE_DIR_GET || s->channel_id != ch_id || s->http_bridge) {
        return;
    }

    now_ms = pal_time_ms();
    s->last_active_ms = now_ms;
    if ((int64_t) seg_idx > s->last_acked_seg_idx) {
        s->last_acked_seg_idx = (int64_t) seg_idx;
    }
    if (conf_off > s->confirmed_offset) {
        s->confirmed_offset = conf_off;
    }

    if (s->eof_sent && s->next_seq > 0u && s->last_acked_seq >= (int64_t) (s->next_seq - 1u) &&
        (s->eof_acked || s->last_acked_seg_idx >= (int64_t) (s->next_seg_idx - 1u))) {
        send_done_event(s->channel_id, s->xfer_id, s->stream_id, s->file_size, s->src_mtime_ms);
        slot_close_and_release(s, false);
        return;
    }

    pump_get_slot(s, now_ms);
}

void file_xfer_handle_abort(uint64_t ch_id, const opslet_envelope_t *env, bool send_resp) {
    char xfer_id[64];
    char resume_id[64];
    uint32_t stream_id = 0u;
    file_xfer_slot_t *s = NULL;
    file_xfer_resume_t *r = NULL;

    xfer_id[0] = '\0';
    resume_id[0] = '\0';
    if (env->raw_data_json != NULL && env->raw_data_len > 0u) {
        int jrc = opslet_json_get_str(env->raw_data_json, env->raw_data_len, "xfer_id",
                                      xfer_id, sizeof(xfer_id));
        if (!file_xfer_json_opt_ok(ch_id, env, send_resp, jrc, "xfer_id")) {
            return;
        }
        jrc = opslet_json_get_str(env->raw_data_json, env->raw_data_len, "resume_id",
                                  resume_id, sizeof(resume_id));
        if (!file_xfer_json_opt_ok(ch_id, env, send_resp, jrc, "resume_id")) {
            return;
        }
        jrc = opslet_json_get_u32(env->raw_data_json, env->raw_data_len, "stream_id",
                                  &stream_id);
        if (!file_xfer_json_opt_ok(ch_id, env, send_resp, jrc, "stream_id")) {
            return;
        }
    }

    if (xfer_id[0] != '\0') {
        s = find_by_xfer_id(xfer_id);
    }
    if (s == NULL && stream_id != 0u) {
        s = find_by_stream(stream_id);
    }
    if (resume_id[0] != '\0') {
        r = resume_find_by_id(resume_id);
    }

    if (s != NULL) {
        transport_channel_t *ch = transport_mgr_find_channel(s->channel_id);
        if (s->http_bridge && ch != NULL && ch->abort_http_file != NULL) {
            ch->abort_http_file(ch, s->xfer_id);
        }
        if (s->resume_id[0] != '\0') {
            file_xfer_resume_t *sr = resume_find_by_id(s->resume_id);
            if (sr != NULL) {
                resume_delete_entry(sr, true);
            }
        }
        slot_close_and_release(s, true);
        if (send_resp) {
            (void) dispatcher_send_resp_ok(ch_id, env->id, env->op, "{\"ok\":true}");
        }
    } else if (r != NULL && !r->http_seg_busy) {
        resume_delete_entry(r, true);
        if (send_resp) {
            (void) dispatcher_send_resp_ok(ch_id, env->id, env->op, "{\"ok\":true}");
        }
    } else if (send_resp) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_NOT_FOUND, "transfer session not found");
    }
}

/* =========================================================================
 * Binary frame handlers (cumulative ACK + segment boundary tracking)
 * ========================================================================= */

void file_xfer_handle_chunk_frame(uint64_t ch_id, const opslet_frame_view_t *frame) {
    file_xfer_slot_t *s;
    uint64_t now_ms;

    if (frame == NULL) {
        return;
    }
    s = find_by_stream(frame->hdr.stream_id);
    if (s == NULL || s->dir != FILE_DIR_PUT || s->channel_id != ch_id) {
        return;
    }

    if ((frame->hdr.flags & OPSLET_FLAG_ERR) != 0u) {
        slot_suspend_put(s);
        return;
    }

    if (s->eof_received) {
        send_ack_frame(ch_id, s->stream_id, frame->hdr.seq, OPSLET_FLAG_ERR);
        send_abort_event(ch_id, s->xfer_id, s->stream_id,
                         OPSLET_ERR_BAD_REQUEST, "chunk received after eof");
        slot_suspend_put(s);
        return;
    }

    if (frame->hdr.seq != s->next_seq) {
        send_ack_frame(ch_id, s->stream_id, frame->hdr.seq, OPSLET_FLAG_ERR);
        send_abort_event(ch_id, s->xfer_id, s->stream_id,
                         OPSLET_ERR_BAD_REQUEST, "out-of-order chunk seq");
        slot_suspend_put(s);
        return;
    }

    if (frame->hdr.len > 0u && frame->payload != NULL) {
        uint64_t flen = (uint64_t) frame->hdr.len;
        if (s->has_expected_size &&
            (flen > s->expected_size || s->bytes_done > s->expected_size - flen)) {
            send_ack_frame(ch_id, s->stream_id, frame->hdr.seq, OPSLET_FLAG_ERR);
            send_abort_event(ch_id, s->xfer_id, s->stream_id,
                             OPSLET_ERR_BAD_REQUEST, "upload exceeds expected size");
            slot_close_and_release(s, true);
            return;
        }
        if (g_fx.cfg != NULL && g_fx.cfg->max_file_size > 0u &&
            (flen > g_fx.cfg->max_file_size || s->bytes_done > g_fx.cfg->max_file_size - flen)) {
            send_ack_frame(ch_id, s->stream_id, frame->hdr.seq, OPSLET_FLAG_ERR);
            send_abort_event(ch_id, s->xfer_id, s->stream_id,
                             OPSLET_ERR_BAD_REQUEST, "file exceeds max_file_size");
            slot_close_and_release(s, true);
            return;
        }
        if (s->cur_seg_bytes + frame->hdr.len > s->segment_size) {
            send_ack_frame(ch_id, s->stream_id, frame->hdr.seq, OPSLET_FLAG_ERR);
            send_abort_event(ch_id, s->xfer_id, s->stream_id,
                             OPSLET_ERR_BAD_REQUEST, "chunk crosses segment boundary");
            slot_suspend_put(s);
            return;
        }
        if (fwrite(frame->payload, 1, (size_t) frame->hdr.len, s->fp) != (size_t) frame->hdr.len) {
            send_ack_frame(ch_id, s->stream_id, frame->hdr.seq, OPSLET_FLAG_ERR);
            send_abort_event(ch_id, s->xfer_id, s->stream_id,
                             OPSLET_ERR_INTERNAL_ERROR, "disk write error");
            slot_suspend_put(s);
            return;
        }
        opslet_sha256_update(&s->seg_sha_ctx, frame->payload, (size_t) frame->hdr.len);
        s->cur_seg_bytes += frame->hdr.len;
        s->bytes_done += flen;
    }

    now_ms = pal_time_ms();
    s->last_active_ms = now_ms;
    s->last_rx_ms = now_ms;
    s->last_rx_seq = frame->hdr.seq;
    s->next_seq++;
    s->unacked_chunks++;

    if ((frame->hdr.flags & OPSLET_FLAG_EOF) != 0u) {
        s->eof_received = true;
        s->eof_seq = frame->hdr.seq;
    }

    {
        bool is_eof = s->eof_received;
        bool seg_full = (s->cur_seg_bytes >= s->segment_size) &&
                        (!s->has_expected_size || s->bytes_done < s->expected_size);
        if (is_eof || seg_full) {
            char actual_sha[65];
            opslet_sha256_final_hex(&s->seg_sha_ctx, actual_sha);
            if (!store_completed_seg(s, s->rx_seg_idx, s->cur_seg_start,
                                     s->cur_seg_bytes, is_eof, actual_sha)) {
                send_ack_frame(ch_id, s->stream_id, s->last_rx_seq, OPSLET_FLAG_ERR);
                send_abort_event(ch_id, s->xfer_id, s->stream_id,
                                 OPSLET_ERR_BAD_REQUEST, "too many unverified segments");
                slot_suspend_put(s);
                return;
            }
            s->rx_seg_idx++;
            s->cur_seg_start += (uint64_t) s->cur_seg_bytes;
            s->cur_seg_bytes = 0u;
            opslet_sha256_init(&s->seg_sha_ctx);

            if (!is_eof && s->unacked_chunks > 0u) {
                send_ack_frame(ch_id, s->stream_id, s->last_rx_seq, OPSLET_FLAG_ACK);
                s->unacked_chunks = 0u;
            }
        }
    }

    try_verify_put_segment(s);
    if (!s->in_use) {
        return;
    }

    if (!s->eof_received && s->unacked_chunks >= s->ack_interval) {
        send_ack_frame(ch_id, s->stream_id, s->last_rx_seq, OPSLET_FLAG_ACK);
        s->unacked_chunks = 0u;
    }
}

void file_xfer_handle_ack_frame(uint64_t ch_id, const opslet_frame_view_t *frame) {
    file_xfer_slot_t *s;
    uint64_t now_ms;

    if (frame == NULL) {
        return;
    }
    s = find_by_stream(frame->hdr.stream_id);
    if (s == NULL || s->dir != FILE_DIR_GET || s->channel_id != ch_id) {
        return;
    }

    if ((frame->hdr.flags & OPSLET_FLAG_ERR) != 0u) {
        slot_close_and_release(s, false);
        return;
    }

    now_ms = pal_time_ms();
    s->last_active_ms = now_ms;
    if ((int64_t) frame->hdr.seq > s->last_acked_seq) {
        s->last_acked_seq = (int64_t) frame->hdr.seq;
    }
    if ((frame->hdr.flags & OPSLET_FLAG_EOF) != 0u) {
        s->eof_acked = true;
    }

    if (s->eof_sent && s->next_seq > 0u && s->last_acked_seq >= (int64_t) (s->next_seq - 1u) &&
        (s->eof_acked || s->last_acked_seg_idx >= (int64_t) (s->next_seg_idx - 1u))) {
        send_done_event(s->channel_id, s->xfer_id, s->stream_id, s->file_size, s->src_mtime_ms);
        slot_close_and_release(s, false);
        return;
    }

    pump_get_slot(s, now_ms);
}

/* =========================================================================
 * Reverse-HTTP file pull/push bridge helpers
 * ========================================================================= */

static void touch_queued_http_bridge_peers(uint64_t channel_id, file_xfer_dir_t dir,
                                           uint32_t exclude_stream_id, uint64_t now_ms) {
    size_t i;
    for (i = 0; i < FILE_XFER_POOL_CAP; i++) {
        file_xfer_slot_t *peer = &g_fx.slots[i];
        if (!peer->in_use || !peer->http_bridge ||
            peer->channel_id != channel_id || peer->dir != dir ||
            peer->stream_id == exclude_stream_id) {
            continue;
        }
        if (dir == FILE_DIR_GET && peer->http_batch_in_flight) {
            continue;
        }
        peer->last_active_ms = now_ms;
    }
}

int file_xfer_http_pull_write(const char *xfer_id, const void *data, size_t len) {
    file_xfer_slot_t *s = find_by_xfer_id(xfer_id);
    uint64_t now_ms;
    if (s == NULL || s->dir != FILE_DIR_PUT || s->fp == NULL) {
        return -1;
    }
    if (len > 0u) {
        uint64_t dlen = (uint64_t) len;
        if (s->has_expected_size &&
            (dlen > s->expected_size || s->bytes_done > s->expected_size - dlen)) {
            return -2;
        }
        if (g_fx.cfg != NULL && g_fx.cfg->max_file_size > 0u &&
            (dlen > g_fx.cfg->max_file_size || s->bytes_done > g_fx.cfg->max_file_size - dlen)) {
            return -2;
        }
        if (fwrite(data, 1, len, s->fp) != len) {
            return -1;
        }
        s->bytes_done += dlen;
    }
    now_ms = pal_time_ms();
    s->last_active_ms = now_ms;
    if (len > 0u && s->http_bridge) {
        touch_queued_http_bridge_peers(s->channel_id, FILE_DIR_PUT, s->stream_id, now_ms);
    }
    return 0;
}

int file_xfer_http_pull_commit_slice(const char *xfer_id, uint64_t confirmed_offset) {
    file_xfer_slot_t *s = find_by_xfer_id(xfer_id);
    uint64_t now_ms;
    if (s == NULL || s->dir != FILE_DIR_PUT || s->fp == NULL) {
        return -1;
    }
    if (fflush(s->fp) != 0) {
        return -1;
    }
    s->confirmed_offset = confirmed_offset;
    s->bytes_done = confirmed_offset;
    now_ms = pal_time_ms();
    s->last_active_ms = now_ms;
    if (s->http_bridge) {
        touch_queued_http_bridge_peers(s->channel_id, FILE_DIR_PUT, s->stream_id, now_ms);
    }
    return 0;
}

int file_xfer_http_pull_rollback_slice(const char *xfer_id, uint64_t *out_confirmed_offset) {
    file_xfer_slot_t *s = find_by_xfer_id(xfer_id);
    if (s == NULL || s->dir != FILE_DIR_PUT || s->fp == NULL) {
        return -1;
    }
    if (pal_file_truncate(s->fp, s->confirmed_offset) != 0) {
        return -1;
    }
    s->bytes_done = s->confirmed_offset;
    s->last_active_ms = pal_time_ms();
    if (out_confirmed_offset != NULL) {
        *out_confirmed_offset = s->confirmed_offset;
    }
    return 0;
}

int file_xfer_http_pull_finish(const char *xfer_id) {
    file_xfer_slot_t *s = find_by_xfer_id(xfer_id);
    if (s == NULL || s->dir != FILE_DIR_PUT) {
        return -1;
    }
    s->confirmed_offset = s->bytes_done;
    return finalize_put_slot(s, false, 0u);
}

void file_xfer_http_pull_suspend(const char *xfer_id) {
    file_xfer_slot_t *s = find_by_xfer_id(xfer_id);
    if (s == NULL || s->dir != FILE_DIR_PUT) {
        return;
    }
    send_abort_event(s->channel_id, s->xfer_id, s->stream_id,
                     OPSLET_ERR_INTERNAL_ERROR, "reverse HTTP pull interrupted; resume available");
    slot_suspend_put(s);
}

void file_xfer_http_pull_abort(const char *xfer_id, int err_code, const char *reason) {
    file_xfer_slot_t *s = find_by_xfer_id(xfer_id);
    if (s == NULL) {
        return;
    }
    send_abort_event(s->channel_id, s->xfer_id, s->stream_id, err_code, reason);
    slot_close_and_release(s, true);
}

bool file_xfer_http_pull_is_active(const char *xfer_id) {
    file_xfer_slot_t *s = find_by_xfer_id(xfer_id);
    return (s != NULL && s->dir == FILE_DIR_PUT);
}

int file_xfer_http_get_next_batch(uint8_t **out_buf, size_t *out_len,
                                  char *out_xfer_id, size_t xfer_id_cap,
                                  uint32_t *out_stream_id, uint32_t *out_last_seq,
                                  bool *out_eof, size_t max_bytes) {
    size_t i;
    file_xfer_slot_t *s = NULL;
    uint8_t *batch = NULL;
    size_t batch_len = 0u;
    size_t batch_cap = 0u;
    int chunks = 0;
    uint32_t last_seq = 0u;
    bool eof = false;
    size_t target_bytes = (max_bytes >= 65536u && max_bytes <= 1048576u)
                              ? max_bytes
                              : OPSLET_DEFAULT_HTTP_PULL_CHUNK_SZ;

    for (i = 0; i < FILE_XFER_POOL_CAP; i++) {
        size_t idx = (g_fx.http_get_rr_cursor + i) % FILE_XFER_POOL_CAP;
        if (g_fx.slots[idx].in_use && g_fx.slots[idx].dir == FILE_DIR_GET &&
            g_fx.slots[idx].http_bridge && !g_fx.slots[idx].http_batch_in_flight &&
            !g_fx.slots[idx].eof_sent) {
            s = &g_fx.slots[idx];
            g_fx.http_get_rr_cursor = (idx + 1u) % FILE_XFER_POOL_CAP;
            break;
        }
    }
    if (s == NULL) {
        return 0;
    }

    while (!eof && (chunks == 0 || batch_len < target_bytes)) {
        size_t nread = 0u;
        opslet_frame_hdr_t hdr;
        size_t frame_sz;
        size_t written = 0u;

        if (s->file_size > s->bytes_done) {
            uint64_t file_rem = s->file_size - s->bytes_done;
            uint32_t seg_rem = s->segment_size - s->cur_seg_bytes;
            size_t want = (size_t) s->chunk_size;
            if ((uint64_t) want > file_rem) {
                want = (size_t) file_rem;
            }
            if (want > (size_t) seg_rem) {
                want = (size_t) seg_rem;
            }
            if (want > 0u) {
                nread = fread(s->io_buf, 1, want, s->fp);
                if (ferror(s->fp)) {
                    free(batch);
                    send_abort_event(s->channel_id, s->xfer_id, s->stream_id,
                                     OPSLET_ERR_INTERNAL_ERROR, "file read error");
                    slot_close_and_release(s, false);
                    return -1;
                }
                if (nread < want && s->bytes_done + (uint64_t) nread < s->file_size) {
                    free(batch);
                    send_abort_event(s->channel_id, s->xfer_id, s->stream_id,
                                     OPSLET_ERR_CONFLICT, "source file truncated during transfer");
                    slot_close_and_release(s, false);
                    return -1;
                }
                if (nread > 0u) {
                    opslet_sha256_update(&s->seg_sha_ctx, s->io_buf, nread);
                    s->cur_seg_bytes += (uint32_t) nread;
                    s->bytes_done += (uint64_t) nread;
                }
            }
            if (s->bytes_done >= s->file_size) {
                eof = true;
            }
        } else {
            eof = true;
        }

        if (eof) {
            uint64_t end_size = 0u;
            uint64_t end_mtime = 0u;
            if (pal_file_stat_fp(s->fp, &end_size, &end_mtime) == 0) {
                if (end_size != s->file_size ||
                    (s->src_mtime_ms > 0u && end_mtime > 0u && end_mtime != s->src_mtime_ms)) {
                    free(batch);
                    send_abort_event(s->channel_id, s->xfer_id, s->stream_id,
                                     OPSLET_ERR_CONFLICT, "source file modified during transfer");
                    slot_close_and_release(s, false);
                    return -1;
                }
            }
        }

        hdr.ver = OPSLET_PROTO_VER;
        hdr.flags = eof ? OPSLET_FLAG_EOF : 0u;
        hdr.kind = (uint8_t) OPSLET_KIND_FILE_CHUNK;
        hdr.stream_id = s->stream_id;
        hdr.seq = s->next_seq;
        hdr.len = (uint32_t) nread;

        frame_sz = OPSLET_FRAME_HDR_SIZE + nread;
        if (batch_len + frame_sz > batch_cap) {
            size_t ncap = (batch_cap == 0u) ? (target_bytes + OPSLET_FRAME_HDR_SIZE * 16u)
                                            : (batch_cap * 2u);
            uint8_t *nb;
            while (ncap < batch_len + frame_sz) {
                ncap *= 2u;
            }
            nb = (uint8_t *) realloc(batch, ncap);
            if (nb == NULL) {
                free(batch);
                send_abort_event(s->channel_id, s->xfer_id, s->stream_id,
                                 OPSLET_ERR_INTERNAL_ERROR, "out of memory");
                slot_close_and_release(s, false);
                return -1;
            }
            batch = nb;
            batch_cap = ncap;
        }

        if (opslet_frame_encode(&hdr, nread > 0u ? s->io_buf : NULL,
                                batch + batch_len, batch_cap - batch_len, &written) != OPSLET_OK) {
            free(batch);
            send_abort_event(s->channel_id, s->xfer_id, s->stream_id,
                             OPSLET_ERR_INTERNAL_ERROR, "frame encode error");
            slot_close_and_release(s, false);
            return -1;
        }
        batch_len += written;
        last_seq = s->next_seq;
        s->next_seq++;
        chunks++;

        if (eof || s->cur_seg_bytes >= s->segment_size) {
            char seg_sha[65];
            opslet_sha256_final_hex(&s->seg_sha_ctx, seg_sha);
            send_seg_hash_event(s->channel_id, s->xfer_id, s->stream_id,
                                s->next_seg_idx, s->cur_seg_start, s->cur_seg_bytes,
                                seg_sha, eof);
            s->next_seg_idx++;
            s->cur_seg_start += (uint64_t) s->cur_seg_bytes;
            s->cur_seg_bytes = 0u;
            opslet_sha256_init(&s->seg_sha_ctx);
        }
    }

    s->http_batch_in_flight = true;
    s->last_active_ms = pal_time_ms();
    if (eof) {
        s->eof_sent = true;
    }

    *out_buf = batch;
    *out_len = batch_len;
    if (out_xfer_id != NULL && xfer_id_cap > 0u) {
        opslet_snprintf(out_xfer_id, xfer_id_cap, "%s", s->xfer_id);
    }
    *out_stream_id = s->stream_id;
    *out_last_seq = last_seq;
    *out_eof = eof;
    return chunks;
}

void file_xfer_http_get_batch_acked(uint32_t stream_id, uint32_t last_seq, bool eof) {
    file_xfer_slot_t *s = find_by_stream(stream_id);
    uint64_t now_ms;
    if (s == NULL || s->dir != FILE_DIR_GET) {
        return;
    }
    now_ms = pal_time_ms();
    s->http_batch_in_flight = false;
    s->last_acked_seq = (int64_t) last_seq;
    s->last_active_ms = now_ms;
    if (s->http_bridge) {
        touch_queued_http_bridge_peers(s->channel_id, FILE_DIR_GET, s->stream_id, now_ms);
    }

    if (eof) {
        send_done_event(s->channel_id, s->xfer_id, s->stream_id, s->file_size, s->src_mtime_ms);
        slot_close_and_release(s, false);
    }
}

void file_xfer_http_get_abort(uint32_t stream_id, const char *reason) {
    file_xfer_slot_t *s = find_by_stream(stream_id);
    if (s == NULL) {
        return;
    }
    send_abort_event(s->channel_id, s->xfer_id, s->stream_id,
                     OPSLET_ERR_INTERNAL_ERROR, reason);
    slot_close_and_release(s, false);
}

void file_xfer_on_channel_close(uint64_t ch_id) {
    size_t i;
    for (i = 0; i < FILE_XFER_POOL_CAP; i++) {
        file_xfer_slot_t *s = &g_fx.slots[i];
        if (s->in_use && s->channel_id == ch_id && !s->http_bridge) {
            if (s->dir == FILE_DIR_PUT) {
                slot_suspend_put(s);
            } else {
                slot_close_and_release(s, false);
            }
        }
    }
}

void file_xfer_tick(uint64_t now_ms) {
    size_t i;

    for (i = 0; i < FILE_XFER_POOL_CAP; i++) {
        file_xfer_slot_t *s = &g_fx.slots[i];
        if (!s->in_use || s->http_bridge) {
            continue;
        }
        if (s->dir == FILE_DIR_GET) {
            pump_get_slot(s, now_ms);
        } else if (s->dir == FILE_DIR_PUT && s->unacked_chunks > 0u && !s->eof_received &&
                   now_ms >= s->last_rx_ms && (now_ms - s->last_rx_ms) >= FILE_XFER_ACK_DELAY_MS) {
            send_ack_frame(s->channel_id, s->stream_id, s->last_rx_seq, OPSLET_FLAG_ACK);
            s->unacked_chunks = 0u;
        }
    }

    if (now_ms - g_fx.last_idle_check_ms < 1000ULL) {
        return;
    }
    g_fx.last_idle_check_ms = now_ms;

    for (i = 0; i < FILE_XFER_POOL_CAP; i++) {
        file_xfer_slot_t *s = &g_fx.slots[i];
        if (s->in_use && now_ms >= s->last_active_ms &&
            (now_ms - s->last_active_ms) > FILE_XFER_IDLE_MS) {
            transport_channel_t *ch = transport_mgr_find_channel(s->channel_id);
            if (s->http_bridge && ch != NULL && ch->abort_http_file != NULL) {
                ch->abort_http_file(ch, s->xfer_id);
            }
            send_abort_event(s->channel_id, s->xfer_id, s->stream_id,
                             OPSLET_ERR_TIMEOUT, "transfer idle timeout");
            if (s->dir == FILE_DIR_PUT) {
                slot_suspend_put(s);
            } else {
                slot_close_and_release(s, false);
            }
        }
    }

    resume_gc_expired(now_ms);
}

void file_xfer_shutdown(void) {
    size_t i;
    for (i = 0; i < FILE_XFER_POOL_CAP; i++) {
        if (g_fx.slots[i].in_use) {
            slot_close_and_release(&g_fx.slots[i], true);
        }
    }
    for (i = 0; i < FILE_XFER_RESUME_MAX; i++) {
        if (g_fx.resumes[i].in_use) {
            resume_delete_entry(&g_fx.resumes[i], true);
        }
    }
    g_fx.http_direct_active = 0u;
    g_fx.http_get_rr_cursor = 0u;
}
