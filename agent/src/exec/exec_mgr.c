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

#include "exec/exec_mgr.h"

#include "dispatcher.h"
#include "opslet/fmt.h"
#include "opslet/log.h"
#include "opslet/pal.h"
#include "opslet/protocol.h"
#include "transport/transport_mgr.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EXEC_SLOT_POOL_SIZE   32u
#define EXEC_MAX_LOG_BYTES    65536u
#define EXEC_RETAIN_MS        120000ULL
#define EXEC_ENV_MAX_PAIRS    128u

typedef enum {
    EXEC_STATE_RUNNING = 1,
    EXEC_STATE_EXITED  = 2,
} exec_state_t;

typedef struct {
    bool          in_use;
    exec_state_t  state;
    char          task_id[32];
    uint32_t      stream_id;
    uint32_t      next_seq;
    uint64_t      channel_id;
    bool          stream_mode;
    char          req_id[64];

    pal_proc_t     *proc;
    exec_stdin_q_t *stdin_q;
    pal_thread_t   *worker;
    char          tmp_script_path[512];

    uint64_t          start_ms;
    uint64_t          deadline_ms;
    uint64_t          exited_ms;
    int               exit_code;
    char              reason[16];
    pal_atomic_flag_t proc_exited;
    bool              timed_out;
    bool              killed;

    /* Combined sliding log buffer (up to 64KB) for exec.log */
    char         *log_buf;
    size_t        log_len;
    size_t        log_cap;
    uint64_t      log_base_offset;
    uint64_t      log_total_bytes;

    /* Separate sync capture buffers (only allocated when stream_mode == false) */
    char         *stdout_buf;
    size_t        stdout_len;
    size_t        stdout_cap;
    char         *stderr_buf;
    size_t        stderr_len;
    size_t        stderr_cap;
    bool          truncated;
} exec_task_t;

typedef struct {
    const opslet_config_t *cfg;
    exec_task_t            slots[EXEC_SLOT_POOL_SIZE];
    uint32_t               next_task_num;
    uint64_t               last_tick_ms;
} exec_mgr_state_t;

static exec_mgr_state_t g_exec;

static void task_free_resources(exec_task_t *t) {
    if (t == NULL) {
        return;
    }
    if (t->worker != NULL) {
        (void) pal_thread_join(t->worker);
        t->worker = NULL;
    }
    if (t->stdin_q != NULL) {
        exec_stdin_q_destroy(t->stdin_q);
        t->stdin_q = NULL;
    }
    if (t->proc != NULL) {
        pal_proc_destroy(t->proc);
        t->proc = NULL;
    }
    if (t->tmp_script_path[0] != '\0') {
        (void) pal_file_remove(t->tmp_script_path);
        t->tmp_script_path[0] = '\0';
    }
    free(t->log_buf);
    free(t->stdout_buf);
    free(t->stderr_buf);
    memset(t, 0, sizeof(*t));
}

int exec_mgr_init(const opslet_config_t *cfg) {
    uint32_t max_tasks = (cfg != NULL && cfg->max_tasks > 0u) ? cfg->max_tasks : 4u;
    memset(&g_exec, 0, sizeof(g_exec));
    g_exec.cfg = cfg;
    g_exec.next_task_num = 1000u;
    g_exec.last_tick_ms = pal_time_ms();
    exec_worker_set_shutting_down(false);
    wakeup_set_stream_cap((size_t) (96u / max_tasks));
    return 0;
}

uint32_t exec_mgr_active_count(void) {
    uint32_t count = 0u;
    size_t i;
    for (i = 0; i < EXEC_SLOT_POOL_SIZE; i++) {
        if (g_exec.slots[i].in_use && g_exec.slots[i].state == EXEC_STATE_RUNNING) {
            count++;
        }
    }
    return count;
}

bool exec_mgr_channel_has_active(uint64_t ch_id) {
    size_t i;
    if (ch_id == 0u) {
        return false;
    }
    for (i = 0; i < EXEC_SLOT_POOL_SIZE; i++) {
        if (g_exec.slots[i].in_use &&
            g_exec.slots[i].state == EXEC_STATE_RUNNING &&
            g_exec.slots[i].channel_id == ch_id) {
            return true;
        }
    }
    return false;
}

static exec_task_t *find_by_task_id(const char *task_id) {
    size_t i;
    if (task_id == NULL || task_id[0] == '\0') {
        return NULL;
    }
    for (i = 0; i < EXEC_SLOT_POOL_SIZE; i++) {
        if (g_exec.slots[i].in_use && strcmp(g_exec.slots[i].task_id, task_id) == 0) {
            return &g_exec.slots[i];
        }
    }
    return NULL;
}

static exec_task_t *find_by_stream_id(uint32_t stream_id) {
    size_t i;
    if (stream_id == 0u) {
        return NULL;
    }
    for (i = 0; i < EXEC_SLOT_POOL_SIZE; i++) {
        if (g_exec.slots[i].in_use && g_exec.slots[i].stream_id == stream_id) {
            return &g_exec.slots[i];
        }
    }
    return NULL;
}

/* Allocate a task slot, reclaiming the oldest retained EXITED slot if all
 * EXEC_SLOT_POOL_SIZE slots are occupied. Returns NULL if all slots are active. */
static exec_task_t *alloc_slot(void) {
    size_t i;
    exec_task_t *oldest_exited = NULL;

    for (i = 0; i < EXEC_SLOT_POOL_SIZE; i++) {
        if (!g_exec.slots[i].in_use) {
            return &g_exec.slots[i];
        }
        if (g_exec.slots[i].state == EXEC_STATE_EXITED) {
            if (oldest_exited == NULL || g_exec.slots[i].exited_ms < oldest_exited->exited_ms) {
                oldest_exited = &g_exec.slots[i];
            }
        }
    }
    if (oldest_exited != NULL) {
        task_free_resources(oldest_exited);
        return oldest_exited;
    }
    return NULL;
}

/* Maintain a fixed-capacity (64 KiB) sliding window over combined stdout/stderr
 * so exec.log can serve recent output after earlier bytes roll off. */
static void append_sliding_log(exec_task_t *t, const uint8_t *data, size_t len) {
    size_t need;
    if (len == 0u) {
        return;
    }
    if (len >= EXEC_MAX_LOG_BYTES) {
        if (t->log_cap < EXEC_MAX_LOG_BYTES) {
            char *nb = (char *) realloc(t->log_buf, EXEC_MAX_LOG_BYTES);
            if (nb == NULL) {
                t->log_total_bytes += len;
                t->log_len = 0u;
                t->log_base_offset = t->log_total_bytes;
                return;
            }
            t->log_buf = nb;
            t->log_cap = EXEC_MAX_LOG_BYTES;
        }
        memcpy(t->log_buf, data + (len - EXEC_MAX_LOG_BYTES), EXEC_MAX_LOG_BYTES);
        t->log_len = EXEC_MAX_LOG_BYTES;
        t->log_total_bytes += len;
        t->log_base_offset = t->log_total_bytes - EXEC_MAX_LOG_BYTES;
        return;
    }

    if (t->log_len + len > EXEC_MAX_LOG_BYTES) {
        size_t drop = (t->log_len + len) - EXEC_MAX_LOG_BYTES;
        if (drop < t->log_len) {
            memmove(t->log_buf, t->log_buf + drop, t->log_len - drop);
            t->log_len -= drop;
        } else {
            t->log_len = 0u;
        }
        t->log_base_offset += drop;
    }

    need = t->log_len + len;
    if (need > t->log_cap) {
        size_t ncap = (t->log_cap == 0u) ? 4096u : t->log_cap;
        char *nb;
        while (ncap < need) {
            ncap *= 2u;
            if (ncap > EXEC_MAX_LOG_BYTES) {
                ncap = EXEC_MAX_LOG_BYTES;
                break;
            }
        }
        nb = (char *) realloc(t->log_buf, ncap);
        if (nb == NULL) {
            t->log_total_bytes += len;
            t->log_len = 0u;
            t->log_base_offset = t->log_total_bytes;
            return;
        }
        t->log_buf = nb;
        t->log_cap = ncap;
    }

    memcpy(t->log_buf + t->log_len, data, len);
    t->log_len += len;
    t->log_total_bytes += len;
}

static void append_bounded_buf(char **buf, size_t *cur_len, size_t *cap, bool *truncated,
                               const uint8_t *data, size_t len) {
    size_t avail;
    size_t take;
    size_t need;

    if (len == 0u) {
        return;
    }
    if (*cur_len >= EXEC_MAX_LOG_BYTES) {
        *truncated = true;
        return;
    }
    avail = EXEC_MAX_LOG_BYTES - *cur_len;
    take = (len <= avail) ? len : avail;
    if (take < len) {
        *truncated = true;
    }

    need = *cur_len + take + 1u;
    if (need > *cap) {
        size_t ncap = (*cap == 0u) ? 4096u : *cap;
        char *nb;
        while (ncap < need) {
            ncap *= 2u;
            if (ncap > EXEC_MAX_LOG_BYTES + 1u) {
                ncap = EXEC_MAX_LOG_BYTES + 1u;
                break;
            }
        }
        nb = (char *) realloc(*buf, ncap);
        if (nb == NULL) {
            *truncated = true;
            return;
        }
        *buf = nb;
        *cap = ncap;
    }

    memcpy(*buf + *cur_len, data, take);
    *cur_len += take;
    (*buf)[*cur_len] = '\0';
}

typedef struct {
    char  *entries[EXEC_ENV_MAX_PAIRS + 1u];
    size_t count;
    int    err;
} env_builder_t;

static int env_kv_cb(const char *key, const char *val, void *user_data) {
    env_builder_t *eb = (env_builder_t *) user_data;
    size_t klen;
    size_t vlen;
    char *item;

    if (eb->count >= EXEC_ENV_MAX_PAIRS) {
        eb->err = OPSLET_ERR_BAD_REQUEST;
        return -1;
    }
    if (key == NULL || key[0] == '\0' || strchr(key, '=') != NULL) {
        eb->err = OPSLET_ERR_BAD_REQUEST;
        return -1;
    }
    klen = strlen(key);
    vlen = (val != NULL) ? strlen(val) : 0u;
    item = (char *) malloc(klen + 1u + vlen + 1u);
    if (item == NULL) {
        eb->err = OPSLET_ERR_INTERNAL_ERROR;
        return -1;
    }
    memcpy(item, key, klen);
    item[klen] = '=';
    if (vlen > 0u) {
        memcpy(item + klen + 1u, val, vlen);
    }
    item[klen + 1u + vlen] = '\0';
    eb->entries[eb->count++] = item;
    eb->entries[eb->count] = NULL;
    return 0;
}

static void env_builder_free(env_builder_t *eb) {
    size_t i;
    for (i = 0; i < eb->count; i++) {
        free(eb->entries[i]);
        eb->entries[i] = NULL;
    }
    eb->count = 0u;
}

#ifdef _WIN32
static const char *win_shell_basename(const char *shell) {
    const char *base = shell;
    const char *p;
    for (p = shell; *p != '\0'; p++) {
        if (*p == '\\' || *p == '/') {
            base = p + 1;
        }
    }
    return base;
}

static bool win_str_ieq(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char) *a) != tolower((unsigned char) *b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool win_shell_is_cmd(const char *shell) {
    const char *base;
    if (shell == NULL || shell[0] == '\0') {
        return true;
    }
    base = win_shell_basename(shell);
    return win_str_ieq(base, "cmd.exe") || win_str_ieq(base, "cmd");
}

static bool win_shell_is_powershell(const char *shell) {
    const char *base;
    if (shell == NULL || shell[0] == '\0') {
        return false;
    }
    base = win_shell_basename(shell);
    return win_str_ieq(base, "powershell.exe") || win_str_ieq(base, "powershell") ||
           win_str_ieq(base, "pwsh.exe") || win_str_ieq(base, "pwsh");
}
#endif

#ifdef _WIN32
static bool win_ps_format_single_quoted_call(const char *path, char *out, size_t out_cap) {
    size_t pos = 0u;
    size_t i;
    if (path == NULL || out == NULL || out_cap < 6u) {
        return false;
    }
    out[pos++] = '&';
    out[pos++] = ' ';
    out[pos++] = '\'';
    for (i = 0u; path[i] != '\0'; i++) {
        if (path[i] == '\'') {
            if (pos + 2u >= out_cap - 1u) {
                return false;
            }
            out[pos++] = '\'';
            out[pos++] = '\'';
        } else if ((unsigned char) path[i] == 0xE2u &&
                   (unsigned char) path[i + 1u] == 0x80u &&
                   (unsigned char) path[i + 2u] >= 0x98u &&
                   (unsigned char) path[i + 2u] <= 0x9Bu) {
            /* PowerShell treats U+2018..U+201B as single quotes; double them to escape */
            if (pos + 6u >= out_cap - 1u) {
                return false;
            }
            memcpy(out + pos, path + i, 3u);
            pos += 3u;
            memcpy(out + pos, path + i, 3u);
            pos += 3u;
            i += 2u;
        } else {
            if (pos + 1u >= out_cap - 1u) {
                return false;
            }
            out[pos++] = path[i];
        }
    }
    if (pos + 2u > out_cap) {
        return false;
    }
    out[pos++] = '\'';
    out[pos] = '\0';
    return true;
}
#endif

static int write_temp_script(uint32_t stream_id, const char *shell,
                             const char *script, size_t script_len,
                             char *out_path, size_t out_cap) {
    static const char hex_digits[] = "0123456789abcdef";
    char tmp_dir[512];
    const char *ext = ".sh";
    FILE *fp = NULL;
    int attempt;

    if (pal_temp_dir(tmp_dir, sizeof(tmp_dir)) != 0 || tmp_dir[0] == '\0') {
        return -1;
    }
#ifdef _WIN32
    if (strchr(tmp_dir, '\n') != NULL || strchr(tmp_dir, '\r') != NULL) {
        return -1;
    }
    if (win_shell_is_cmd(shell)) {
        /* Reject cmd.exe metacharacters that expand or break quoting in /C "<path>" */
        if (strpbrk(tmp_dir, "\"%!^&|<>()") != NULL) {
            return -1;
        }
        ext = ".cmd";
    } else if (win_shell_is_powershell(shell)) {
        /* PowerShell uses single-quoted call (& '...') which disables $ and backtick expansion */
        ext = ".ps1";
    } else {
        if (strchr(tmp_dir, '\'') != NULL || strchr(tmp_dir, '"') != NULL) {
            return -1;
        }
    }
#else
    (void) shell;
    if (strchr(tmp_dir, '\'') != NULL || strchr(tmp_dir, '"') != NULL ||
        strchr(tmp_dir, '\n') != NULL) {
        opslet_snprintf(tmp_dir, sizeof(tmp_dir), "%s", "/tmp");
    }
#endif

    for (attempt = 0; attempt < 8; attempt++) {
        uint8_t rnd[8];
        char rhex[17];
        size_t i;
        int n;

        if (pal_random_bytes(rnd, sizeof(rnd)) != 0) {
            uint64_t fallback = pal_time_ms() ^ ((uint64_t) stream_id << 32) ^ (uint64_t) attempt;
            memcpy(rnd, &fallback, sizeof(rnd));
        }
        for (i = 0u; i < sizeof(rnd); i++) {
            rhex[i * 2u] = hex_digits[(rnd[i] >> 4) & 0x0Fu];
            rhex[i * 2u + 1u] = hex_digits[rnd[i] & 0x0Fu];
        }
        rhex[16] = '\0';

#ifdef _WIN32
        {
            size_t dlen = strlen(tmp_dir);
            const char *sep = (dlen > 0u && (tmp_dir[dlen - 1u] == '\\' || tmp_dir[dlen - 1u] == '/'))
                                  ? ""
                                  : "\\";
            n = opslet_snprintf(out_path, out_cap, "%s%s.opslet_scr_%lu_%u_%s%s",
                         tmp_dir, sep, pal_getpid(), (unsigned) stream_id, rhex, ext);
        }
#else
        n = opslet_snprintf(out_path, out_cap, "%s/.opslet_scr_%lu_%u_%s%s",
                     tmp_dir, pal_getpid(), (unsigned) stream_id, rhex, ext);
#endif
        if (n < 0 || (size_t) n >= out_cap) {
            return -1;
        }

        fp = pal_file_open_excl(out_path);
        if (fp != NULL) {
            break;
        }
        if (errno != EEXIST) {
            return -1;
        }
    }
    if (fp == NULL) {
        return -1;
    }

    {
        const char *write_ptr = script;
        size_t write_len = script_len;
#ifdef _WIN32
        bool has_bom = (script != NULL && script_len >= 3u &&
                        (unsigned char) script[0] == 0xEFu &&
                        (unsigned char) script[1] == 0xBBu &&
                        (unsigned char) script[2] == 0xBFu);
        if (win_shell_is_cmd(shell)) {
            /* cmd.exe rejects leading UTF-8 BOM under CP65001; strip it. */
            if (has_bom) {
                write_ptr = script + 3u;
                write_len = script_len - 3u;
            }
        } else if (win_shell_is_powershell(shell)) {
            /* Windows PowerShell 5.1 reads BOM-less .ps1 files as ACP; ensure UTF-8 BOM. */
            if (!has_bom) {
                static const unsigned char k_utf8_bom[3] = { 0xEFu, 0xBBu, 0xBFu };
                if (fwrite(k_utf8_bom, 1, sizeof(k_utf8_bom), fp) != sizeof(k_utf8_bom)) {
                    fclose(fp);
                    (void) pal_file_remove(out_path);
                    return -1;
                }
            }
        }
#endif
        if (write_len > 0u && fwrite(write_ptr, 1, write_len, fp) != write_len) {
            fclose(fp);
            (void) pal_file_remove(out_path);
            return -1;
        }
    }
    if (fclose(fp) != 0) {
        (void) pal_file_remove(out_path);
        return -1;
    }
    return 0;
}

static bool exec_json_opt_ok(uint64_t ch_id, const opslet_envelope_t *env,
                             int rc, const char *field) {
    char msg[96];
    if (rc == OPSLET_OK || rc == OPSLET_E_NOT_FOUND) {
        return true;
    }
    if (rc == OPSLET_E_NOMEM) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        return false;
    }
    opslet_snprintf(msg, sizeof(msg), "invalid %s parameter", field);
    (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                    OPSLET_ERR_BAD_REQUEST, msg);
    return false;
}

/* Handle exec.run: validate command/script, cwd sandbox, env, and timeouts;
 * spawn the child process with an async stdin queue and output reader thread.
 * Streaming channels get an immediate task_id response; sync channels wait
 * until WAKEUP_EV_EXEC_EXIT to receive stdout/stderr in one response. */
void exec_mgr_handle_run(uint64_t ch_id, const opslet_envelope_t *env) {
    const char *dj = env->raw_data_json;
    size_t dlen = env->raw_data_len;
    char *cmd_str = NULL;
    size_t cmd_len = 0u;
    char *script_str = NULL;
    size_t script_len = 0u;
    char *stdin_str = NULL;
    size_t stdin_len = 0u;
    char shell_buf[256];
    char cwd_buf[1024];
    char resolved_cwd[1024];
    bool has_shell = false;
    bool has_cwd = false;
    bool stdin_eof = true;
    uint32_t timeout_ms;
    bool stream_mode = true;
    int rc;
    transport_channel_t *ch;
    env_builder_t eb;
    exec_task_t *slot = NULL;
    uint32_t stream_id;
    char tmp_script[512];
    char script_cmd_buf[1100];
    pal_spawn_opts_t sopts;
    pal_proc_t *proc = NULL;
    exec_stdin_q_t *stdin_q = NULL;
    exec_worker_arg_t *warg = NULL;
    pal_thread_t *worker = NULL;

    memset(&eb, 0, sizeof(eb));
    tmp_script[0] = '\0';
    shell_buf[0] = '\0';
    cwd_buf[0] = '\0';
    resolved_cwd[0] = '\0';

    if (dj == NULL || dlen == 0u) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_BAD_REQUEST, "missing data object");
        return;
    }

    ch = transport_mgr_find_channel(ch_id);
    if (ch != NULL) {
        stream_mode = ch->default_stream;
    }

    rc = opslet_json_get_str_alloc(dj, dlen, "cmd", &cmd_str, &cmd_len);
    if (!exec_json_opt_ok(ch_id, env, rc, "cmd")) {
        goto cleanup;
    }
    rc = opslet_json_get_str_alloc(dj, dlen, "script", &script_str, &script_len);
    if (!exec_json_opt_ok(ch_id, env, rc, "script")) {
        goto cleanup;
    }
    if ((cmd_str == NULL || cmd_len == 0u) && (script_str == NULL || script_len == 0u)) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_BAD_REQUEST, "cmd or script is required");
        goto cleanup;
    }

    rc = opslet_json_get_str(dj, dlen, "shell", shell_buf, sizeof(shell_buf));
    if (!exec_json_opt_ok(ch_id, env, rc, "shell")) {
        goto cleanup;
    }
    if (rc == OPSLET_OK && shell_buf[0] != '\0') {
        has_shell = true;
    }

    rc = opslet_json_get_str(dj, dlen, "cwd", cwd_buf, sizeof(cwd_buf));
    if (!exec_json_opt_ok(ch_id, env, rc, "cwd")) {
        goto cleanup;
    }
    if (rc == OPSLET_OK && cwd_buf[0] != '\0') {
        has_cwd = true;
    }

    rc = opslet_json_get_str_alloc(dj, dlen, "stdin", &stdin_str, &stdin_len);
    if (!exec_json_opt_ok(ch_id, env, rc, "stdin")) {
        goto cleanup;
    }
    rc = opslet_json_get_bool(dj, dlen, "stdin_eof", &stdin_eof);
    if (!exec_json_opt_ok(ch_id, env, rc, "stdin_eof")) {
        goto cleanup;
    }
    rc = opslet_json_get_bool(dj, dlen, "stream", &stream_mode);
    if (!exec_json_opt_ok(ch_id, env, rc, "stream")) {
        goto cleanup;
    }

    if (stdin_len > EXEC_STDIN_MAX_QUEUE_BYTES) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_BAD_REQUEST, "stdin exceeds max buffer size");
        goto cleanup;
    }

    timeout_ms = (g_exec.cfg != NULL) ? g_exec.cfg->default_timeout_ms : 60000u;
    rc = opslet_json_get_u32(dj, dlen, "timeout_ms", &timeout_ms);
    if (!exec_json_opt_ok(ch_id, env, rc, "timeout_ms")) {
        goto cleanup;
    }
    if (rc == OPSLET_OK) {
        if (timeout_ms == 0u ||
            (g_exec.cfg != NULL && timeout_ms > g_exec.cfg->max_timeout_ms)) {
            timeout_ms = (g_exec.cfg != NULL) ? g_exec.cfg->max_timeout_ms : 3600000u;
        }
    }

    /* Validate cwd against root_dir boundary */
    if (has_cwd) {
        int prc = opslet_path_check_root(g_exec.cfg, cwd_buf, false,
                                         resolved_cwd, sizeof(resolved_cwd));
        if (prc != OPSLET_ERR_OK) {
            OPSLET_LOGW("exec", "rejected cwd channel=%llu code=%d",
                        (unsigned long long) ch_id, prc);
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op, prc,
                                            prc == OPSLET_ERR_FORBIDDEN
                                                ? "cwd escapes root_dir"
                                                : "cwd not found");
            goto cleanup;
        }
    } else if (g_exec.cfg != NULL && g_exec.cfg->root_dir_real[0] != '\0') {
        opslet_snprintf(resolved_cwd, sizeof(resolved_cwd), "%s", g_exec.cfg->root_dir_real);
        has_cwd = true;
    }

    /* Parse optional env map */
    {
        int erc = opslet_json_iter_str_map(dj, dlen, "env", env_kv_cb, &eb);
        if (erc != OPSLET_OK && erc != OPSLET_E_NOT_FOUND) {
            int code = (eb.err != 0) ? eb.err : OPSLET_ERR_BAD_REQUEST;
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op, code, "invalid env map");
            goto cleanup;
        }
    }

    /* Enforce concurrent running task cap */
    if (g_exec.cfg != NULL && exec_mgr_active_count() >= g_exec.cfg->max_tasks) {
        OPSLET_LOGW("exec", "max concurrent tasks reached channel=%llu max_tasks=%u",
                    (unsigned long long) ch_id, (unsigned) g_exec.cfg->max_tasks);
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_BUSY, "max concurrent tasks reached");
        goto cleanup;
    }

    slot = alloc_slot();
    if (slot == NULL) {
        OPSLET_LOGW("exec", "task slot pool exhausted channel=%llu", (unsigned long long) ch_id);
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_BUSY, "task slot pool exhausted");
        goto cleanup;
    }

    stream_id = dispatcher_next_stream_id();

    memset(&sopts, 0, sizeof(sopts));
    sopts.shell = has_shell ? shell_buf : NULL;
    sopts.cwd = has_cwd ? resolved_cwd : NULL;
    sopts.envp = (eb.count > 0u) ? (const char *const *) eb.entries : NULL;

    if (script_str != NULL && script_len > 0u) {
        if (write_temp_script(stream_id, sopts.shell, script_str, script_len,
                              tmp_script, sizeof(tmp_script)) != 0) {
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                            OPSLET_ERR_INTERNAL_ERROR, "failed to create temp script");
            goto cleanup;
        }
#ifdef _WIN32
        if (win_shell_is_cmd(sopts.shell)) {
            opslet_snprintf(script_cmd_buf, sizeof(script_cmd_buf), "\"%s\"", tmp_script);
        } else if (win_shell_is_powershell(sopts.shell)) {
            if (!win_ps_format_single_quoted_call(tmp_script, script_cmd_buf,
                                                  sizeof(script_cmd_buf))) {
                (void) pal_file_remove(tmp_script);
                (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                                OPSLET_ERR_INTERNAL_ERROR,
                                                "temp script path too long");
                goto cleanup;
            }
        } else {
            opslet_snprintf(script_cmd_buf, sizeof(script_cmd_buf), "exec \"$0\" '%s'", tmp_script);
        }
#else
        opslet_snprintf(script_cmd_buf, sizeof(script_cmd_buf), "exec \"$0\" '%s'", tmp_script);
#endif
        sopts.cmd = script_cmd_buf;
    } else {
        sopts.cmd = cmd_str;
    }

    if (pal_proc_spawn(&proc, &sopts) != 0) {
        int err_code = (errno == ENOENT) ? OPSLET_ERR_NOT_FOUND : OPSLET_ERR_INTERNAL_ERROR;
        OPSLET_LOGW("exec", "spawn failed channel=%llu errno=%d", (unsigned long long) ch_id, errno);
        if (tmp_script[0] != '\0') {
            (void) pal_file_remove(tmp_script);
        }
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op, err_code,
                                        "failed to spawn process");
        goto cleanup;
    }

    stdin_q = exec_stdin_q_create(proc);
    if (stdin_q == NULL) {
        pal_proc_destroy(proc);
        if (tmp_script[0] != '\0') {
            (void) pal_file_remove(tmp_script);
        }
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        goto cleanup;
    }

    if (stdin_str != NULL && stdin_len > 0u) {
        if (exec_stdin_q_enqueue_initial(stdin_q, stdin_str, stdin_len, stdin_eof) != 0) {
            exec_stdin_q_destroy(stdin_q);
            pal_proc_destroy(proc);
            if (tmp_script[0] != '\0') {
                (void) pal_file_remove(tmp_script);
            }
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                            OPSLET_ERR_INTERNAL_ERROR, "out of memory");
            goto cleanup;
        }
    } else if (stdin_eof) {
        (void) exec_stdin_q_push(stdin_q, NULL, 0u, true, false);
    }

    if (stdin_str != NULL && stdin_len > 0u) {
        if (exec_stdin_q_start_writer(stdin_q) != 0) {
            (void) pal_proc_kill_tree(proc);
            exec_stdin_q_destroy(stdin_q);
            pal_proc_destroy(proc);
            if (tmp_script[0] != '\0') {
                (void) pal_file_remove(tmp_script);
            }
            OPSLET_LOGW("exec", "failed to create stdin writer thread channel=%llu",
                        (unsigned long long) ch_id);
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                            OPSLET_ERR_INTERNAL_ERROR, "failed to create stdin writer thread");
            goto cleanup;
        }
    }

    warg = (exec_worker_arg_t *) calloc(1, sizeof(*warg));
    if (warg == NULL) {
        (void) pal_proc_kill_tree(proc);
        exec_stdin_q_destroy(stdin_q);
        pal_proc_destroy(proc);
        if (tmp_script[0] != '\0') {
            (void) pal_file_remove(tmp_script);
        }
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        goto cleanup;
    }
    memset(slot, 0, sizeof(*slot));
    warg->proc = proc;
    warg->stdin_q = stdin_q;
    warg->stream_id = stream_id;
    warg->proc_exited = &slot->proc_exited;

    if (pal_thread_create(&worker, exec_worker_entry, warg) != 0) {
        free(warg);
        (void) pal_proc_kill_tree(proc);
        exec_stdin_q_destroy(stdin_q);
        pal_proc_destroy(proc);
        if (tmp_script[0] != '\0') {
            (void) pal_file_remove(tmp_script);
        }
        OPSLET_LOGW("exec", "failed to create worker thread channel=%llu",
                    (unsigned long long) ch_id);
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_INTERNAL_ERROR, "failed to create worker thread");
        goto cleanup;
    }

    /* Commit slot (already zeroed before worker start so proc_exited is preserved) */
    g_exec.next_task_num++;
    slot->in_use = true;
    slot->state = EXEC_STATE_RUNNING;
    opslet_snprintf(slot->task_id, sizeof(slot->task_id), "t-%u", (unsigned) g_exec.next_task_num);
    slot->stream_id = stream_id;
    slot->next_seq = 0u;
    slot->channel_id = ch_id;
    slot->stream_mode = stream_mode;
    opslet_snprintf(slot->req_id, sizeof(slot->req_id), "%s", env->id);
    slot->proc = proc;
    slot->stdin_q = stdin_q;
    slot->worker = worker;
    if (tmp_script[0] != '\0') {
        opslet_snprintf(slot->tmp_script_path, sizeof(slot->tmp_script_path), "%s", tmp_script);
    }
    slot->start_ms = pal_time_ms();
    slot->deadline_ms = slot->start_ms + (uint64_t) timeout_ms;
    opslet_snprintf(slot->reason, sizeof(slot->reason), "%s", "ok");

    OPSLET_LOGI("exec", "task started task_id=%s channel=%llu stream=%d timeout_ms=%u",
                slot->task_id, (unsigned long long) ch_id,
                stream_mode ? 1 : 0, (unsigned) timeout_ms);

    if (stream_mode) {
        char data_buf[160];
        opslet_snprintf(data_buf, sizeof(data_buf),
                 "{\"task_id\":\"%s\",\"stream_id\":%u,\"status\":\"running\"}",
                 slot->task_id, (unsigned) slot->stream_id);
        (void) dispatcher_send_resp_ok(ch_id, env->id, env->op, data_buf);
    }
    /* If stream_mode == false, response is deferred until WAKEUP_EV_EXEC_EXIT */

cleanup:
    env_builder_free(&eb);
    free(cmd_str);
    free(script_str);
    free(stdin_str);
}

void exec_mgr_handle_stdin_ctrl(uint64_t ch_id, const opslet_envelope_t *env) {
    char task_id[64];
    char *data_str = NULL;
    size_t data_len = 0u;
    bool eof = false;
    int jrc;
    exec_task_t *t;

    if (env->raw_data_json == NULL ||
        opslet_json_get_str(env->raw_data_json, env->raw_data_len, "task_id",
                            task_id, sizeof(task_id)) != OPSLET_OK) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_BAD_REQUEST, "task_id is required");
        return;
    }

    t = find_by_task_id(task_id);
    if (t == NULL) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_NOT_FOUND, "task not found");
        return;
    }
    if (t->state != EXEC_STATE_RUNNING || t->proc == NULL || t->stdin_q == NULL) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_CONFLICT, "task is not running");
        return;
    }

    jrc = opslet_json_get_str_alloc(env->raw_data_json, env->raw_data_len, "data",
                                    &data_str, &data_len);
    if (!exec_json_opt_ok(ch_id, env, jrc, "data")) {
        return;
    }
    jrc = opslet_json_get_bool(env->raw_data_json, env->raw_data_len, "eof", &eof);
    if (!exec_json_opt_ok(ch_id, env, jrc, "eof")) {
        free(data_str);
        return;
    }

    {
        exec_stdin_rc_t rc = exec_stdin_q_push(t->stdin_q, data_str, data_len, eof, false);
        free(data_str);
        if (rc == EXEC_STDIN_BUSY) {
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                            OPSLET_ERR_BUSY, "stdin queue full");
            return;
        }
        if (rc == EXEC_STDIN_CLOSED) {
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                            OPSLET_ERR_INTERNAL_ERROR, "stdin closed or write failed");
            return;
        }
        if (rc != EXEC_STDIN_OK) {
            (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                            OPSLET_ERR_INTERNAL_ERROR, "failed to enqueue stdin");
            return;
        }
    }

    (void) dispatcher_send_resp_ok(ch_id, env->id, env->op, "{\"ok\":true}");
}

void exec_mgr_handle_stdin_frame(uint64_t ch_id, const opslet_frame_view_t *frame) {
    exec_task_t *t;

    if (frame == NULL) {
        return;
    }
    t = find_by_stream_id(frame->hdr.stream_id);
    if (t == NULL || t->state != EXEC_STATE_RUNNING || t->proc == NULL ||
        t->stdin_q == NULL || t->channel_id != ch_id) {
        return;
    }
    (void) exec_stdin_q_push(t->stdin_q, frame->payload, (size_t) frame->hdr.len,
                             (frame->hdr.flags & OPSLET_FLAG_EOF) != 0u, true);
}

void exec_mgr_handle_kill(uint64_t ch_id, const opslet_envelope_t *env) {
    char task_id[64];
    exec_task_t *t;

    if (env->raw_data_json == NULL ||
        opslet_json_get_str(env->raw_data_json, env->raw_data_len, "task_id",
                            task_id, sizeof(task_id)) != OPSLET_OK) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_BAD_REQUEST, "task_id is required");
        return;
    }

    t = find_by_task_id(task_id);
    if (t == NULL) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_NOT_FOUND, "task not found");
        return;
    }

    if (t->state == EXEC_STATE_RUNNING && t->proc != NULL) {
        t->killed = true;
        OPSLET_LOGI("exec", "task kill requested task_id=%s", task_id);
        (void) pal_proc_kill_tree(t->proc);
        exec_stdin_q_abort(t->stdin_q);
    }

    (void) dispatcher_send_resp_ok(ch_id, env->id, env->op,
                                   "{\"ok\":true,\"status\":\"killed\"}");
}

void exec_mgr_handle_status(uint64_t ch_id, const opslet_envelope_t *env) {
    char task_id[64];
    exec_task_t *t;
    opslet_jbuf_t jb;
    char *data;

    if (env->raw_data_json == NULL ||
        opslet_json_get_str(env->raw_data_json, env->raw_data_len, "task_id",
                            task_id, sizeof(task_id)) != OPSLET_OK) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_BAD_REQUEST, "task_id is required");
        return;
    }

    t = find_by_task_id(task_id);
    if (t == NULL) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_NOT_FOUND, "task not found");
        return;
    }

    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"task_id\":");
    (void) opslet_jbuf_append_json_cstr(&jb, t->task_id);
    (void) opslet_jbuf_append_cstr(&jb, ",\"stream_id\":");
    (void) opslet_jbuf_append_u64(&jb, t->stream_id);
    (void) opslet_jbuf_append_cstr(&jb, ",\"status\":");
    (void) opslet_jbuf_append_json_cstr(&jb, t->state == EXEC_STATE_RUNNING ? "running" : "exited");
    if (t->state == EXEC_STATE_EXITED) {
        (void) opslet_jbuf_append_cstr(&jb, ",\"exit_code\":");
        (void) opslet_jbuf_append_i64(&jb, t->exit_code);
        (void) opslet_jbuf_append_cstr(&jb, ",\"reason\":");
        (void) opslet_jbuf_append_json_cstr(&jb, t->reason);
    } else {
        (void) opslet_jbuf_append_cstr(&jb, ",\"exit_code\":null,\"reason\":\"\"");
    }
    (void) opslet_jbuf_append_cstr(&jb, ",\"log_size\":");
    (void) opslet_jbuf_append_u64(&jb, t->log_total_bytes);
    (void) opslet_jbuf_append_char(&jb, '}');

    data = opslet_jbuf_detach(&jb, NULL);
    if (data == NULL) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        return;
    }
    if (dispatcher_send_resp_ok(ch_id, env->id, env->op, data) != 0) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_INTERNAL_ERROR, "failed to encode status response");
    }
    free(data);
}

/* Append arbitrary raw process bytes as a valid UTF-8, NUL-free JSON string.
 * Replaces NUL (0x00) and invalid/truncated RFC 3629 UTF-8 byte sequences with
 * U+FFFD (\xEF\xBF\xBD) so JSON control envelopes never fail \u0000 validation
 * or trigger WebSocket RFC 6455 close 1007 / strict UTF-8 decoder errors. */
static int jbuf_append_json_sanitized_bytes(opslet_jbuf_t *jb,
                                            const char *src, size_t len) {
    static const char hex_lut[] = "0123456789abcdef";
    static const char utf8_repl[] = "\xEF\xBF\xBD";
    const uint8_t *p = (const uint8_t *) src;
    size_t i = 0u;

    (void) opslet_jbuf_append_char(jb, '"');
    if (src == NULL || len == 0u) {
        return opslet_jbuf_append_char(jb, '"');
    }

    while (i < len) {
        size_t span_start = i;
        while (i < len) {
            uint8_t b0 = p[i];
            if (b0 >= 0x20u && b0 < 0x80u && b0 != (uint8_t) '"' && b0 != (uint8_t) '\\') {
                i++;
                continue;
            }
            if (b0 >= 0xC2u && b0 <= 0xDFu) {
                if (i + 1u < len && (p[i + 1u] & 0xC0u) == 0x80u) {
                    i += 2u;
                    continue;
                }
            } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
                if (i + 2u < len &&
                    (p[i + 1u] & 0xC0u) == 0x80u &&
                    (p[i + 2u] & 0xC0u) == 0x80u) {
                    uint8_t b1 = p[i + 1u];
                    if ((b0 == 0xE0u && b1 >= 0xA0u) ||
                        (b0 == 0xEDu && b1 <= 0x9Fu) ||
                        (b0 != 0xE0u && b0 != 0xEDu)) {
                        i += 3u;
                        continue;
                    }
                }
            } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
                if (i + 3u < len &&
                    (p[i + 1u] & 0xC0u) == 0x80u &&
                    (p[i + 2u] & 0xC0u) == 0x80u &&
                    (p[i + 3u] & 0xC0u) == 0x80u) {
                    uint8_t b1 = p[i + 1u];
                    if ((b0 == 0xF0u && b1 >= 0x90u) ||
                        (b0 == 0xF4u && b1 <= 0x8Fu) ||
                        (b0 >= 0xF1u && b0 <= 0xF3u)) {
                        i += 4u;
                        continue;
                    }
                }
            }
            break;
        }

        if (i > span_start) {
            (void) opslet_jbuf_append_raw(jb, src + span_start, i - span_start);
        }
        if (i >= len) {
            break;
        }

        {
            uint8_t c = p[i++];
            switch (c) {
                case '"':  (void) opslet_jbuf_append_raw(jb, "\\\"", 2u); break;
                case '\\': (void) opslet_jbuf_append_raw(jb, "\\\\", 2u); break;
                case '\b': (void) opslet_jbuf_append_raw(jb, "\\b", 2u);  break;
                case '\f': (void) opslet_jbuf_append_raw(jb, "\\f", 2u);  break;
                case '\n': (void) opslet_jbuf_append_raw(jb, "\\n", 2u);  break;
                case '\r': (void) opslet_jbuf_append_raw(jb, "\\r", 2u);  break;
                case '\t': (void) opslet_jbuf_append_raw(jb, "\\t", 2u);  break;
                default:
                    if (c > 0x00u && c < 0x20u) {
                        char esc[6];
                        esc[0] = '\\';
                        esc[1] = 'u';
                        esc[2] = '0';
                        esc[3] = '0';
                        esc[4] = hex_lut[(c >> 4) & 0x0Fu];
                        esc[5] = hex_lut[c & 0x0Fu];
                        (void) opslet_jbuf_append_raw(jb, esc, 6u);
                    } else {
                        (void) opslet_jbuf_append_raw(jb, utf8_repl, 3u);
                    }
                    break;
            }
        }
    }

    return opslet_jbuf_append_char(jb, '"');
}

static char *build_log_data_json(const exec_task_t *t, uint64_t offset, uint32_t limit) {
    opslet_jbuf_t jb;
    uint64_t eff_offset = offset;
    uint64_t avail = 0u;
    uint64_t next_offset;
    size_t start_idx = 0u;
    bool eof;

    if (limit == 0u || limit > EXEC_MAX_LOG_BYTES) {
        limit = 32768u;
    }

    if (eff_offset < t->log_base_offset) {
        eff_offset = t->log_base_offset;
    }
    if (eff_offset >= t->log_total_bytes || t->log_len == 0u) {
        avail = 0u;
        next_offset = t->log_total_bytes;
    } else {
        uint64_t rel = eff_offset - t->log_base_offset;
        if (rel >= (uint64_t) t->log_len) {
            avail = 0u;
            next_offset = t->log_total_bytes;
        } else {
            uint64_t buf_rem = (uint64_t) t->log_len - rel;
            start_idx = (size_t) rel;
            avail = t->log_total_bytes - eff_offset;
            if (avail > buf_rem) {
                avail = buf_rem;
            }
            if (avail > (uint64_t) limit) {
                avail = (uint64_t) limit;
            }
            next_offset = eff_offset + avail;
        }
    }
    eof = (t->state == EXEC_STATE_EXITED) && (next_offset >= t->log_total_bytes);

    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"task_id\":");
    (void) opslet_jbuf_append_json_cstr(&jb, t->task_id);
    (void) opslet_jbuf_append_cstr(&jb, ",\"offset\":");
    (void) opslet_jbuf_append_u64(&jb, eff_offset);
    (void) opslet_jbuf_append_cstr(&jb, ",\"next_offset\":");
    (void) opslet_jbuf_append_u64(&jb, next_offset);
    (void) opslet_jbuf_append_cstr(&jb, ",\"eof\":");
    (void) opslet_jbuf_append_bool(&jb, eof);
    (void) opslet_jbuf_append_cstr(&jb, ",\"status\":");
    (void) opslet_jbuf_append_json_cstr(&jb, t->state == EXEC_STATE_RUNNING ? "running" : "exited");
    (void) opslet_jbuf_append_cstr(&jb, ",\"exit_code\":");
    if (t->state == EXEC_STATE_EXITED) {
        (void) opslet_jbuf_append_i64(&jb, t->exit_code);
    } else {
        (void) opslet_jbuf_append_cstr(&jb, "null");
    }
    (void) opslet_jbuf_append_cstr(&jb, ",\"data\":");
    if (avail > 0u && t->log_buf != NULL) {
        (void) jbuf_append_json_sanitized_bytes(&jb, t->log_buf + start_idx, (size_t) avail);
    } else {
        (void) opslet_jbuf_append_cstr(&jb, "\"\"");
    }
    (void) opslet_jbuf_append_char(&jb, '}');
    return opslet_jbuf_detach(&jb, NULL);
}

void exec_mgr_handle_log(uint64_t ch_id, const opslet_envelope_t *env) {
    char task_id[64];
    uint64_t offset = 0u;
    uint32_t limit = 32768u;
    int rc;
    exec_task_t *t;
    char *data;

    if (env->raw_data_json == NULL ||
        opslet_json_get_str(env->raw_data_json, env->raw_data_len, "task_id",
                            task_id, sizeof(task_id)) != OPSLET_OK) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_BAD_REQUEST, "task_id is required");
        return;
    }

    rc = opslet_json_get_u64(env->raw_data_json, env->raw_data_len, "offset", &offset);
    if (!exec_json_opt_ok(ch_id, env, rc, "offset")) {
        return;
    }
    rc = opslet_json_get_u32(env->raw_data_json, env->raw_data_len, "limit", &limit);
    if (!exec_json_opt_ok(ch_id, env, rc, "limit")) {
        return;
    }

    t = find_by_task_id(task_id);
    if (t == NULL) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_NOT_FOUND, "task not found");
        return;
    }

    data = build_log_data_json(t, offset, limit);
    if (data == NULL) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        return;
    }
    if (dispatcher_send_resp_ok(ch_id, env->id, env->op, data) != 0) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_INTERNAL_ERROR, "failed to encode log response");
    }
    free(data);
}

char *exec_mgr_build_log_resp(const char *req_id, const char *task_id,
                              uint64_t offset, uint32_t limit,
                              int *out_http_status, size_t *out_len) {
    exec_task_t *t = find_by_task_id(task_id);
    int64_t ts = (int64_t) pal_wall_time_ms();
    char *data;
    char *resp;

    if (t == NULL) {
        if (out_http_status != NULL) {
            *out_http_status = 404;
        }
        return opslet_envelope_build_resp_err(req_id, "exec.log", ts,
                                              OPSLET_ERR_NOT_FOUND, "task not found", out_len);
    }

    data = build_log_data_json(t, offset, limit);
    if (data == NULL) {
        if (out_http_status != NULL) {
            *out_http_status = 500;
        }
        return opslet_envelope_build_resp_err(req_id, "exec.log", ts,
                                              OPSLET_ERR_INTERNAL_ERROR, "out of memory", out_len);
    }
    if (out_http_status != NULL) {
        *out_http_status = 200;
    }
    resp = opslet_envelope_build_resp_ok(req_id, "exec.log", ts, data, out_len);
    free(data);
    return resp;
}

/* Backpressure predicate queried by wakeup_drain(): pause delivering output
 * for a streaming task when its transport write buffer is saturated, while
 * always allowing exit events or drained/killed tasks to proceed. */
bool exec_mgr_can_consume_wakeup(const wakeup_event_t *ev) {
    exec_task_t *t;
    transport_channel_t *ch;

    if (ev == NULL || ev->type != WAKEUP_EV_EXEC_OUTPUT) {
        return true;
    }
    t = find_by_stream_id(ev->stream_id);
    if (t == NULL || !t->stream_mode || t->killed || t->timed_out || t->channel_id == 0u) {
        return true;
    }
    ch = transport_mgr_find_channel(t->channel_id);
    if (ch == NULL || !ch->can_stream) {
        return true;
    }
    return transport_mgr_can_write(t->channel_id);
}

/* Main-thread wakeup callback: append output to log/capture buffers (or emit
 * binary frames), and on EXEC_EXIT join the worker, release OS handles, and
 * send exec.exit (stream mode) or the deferred exec.run response (sync mode). */
void exec_mgr_on_wakeup(const wakeup_event_t *ev) {
    exec_task_t *t;

    if (ev == NULL) {
        return;
    }
    t = find_by_stream_id(ev->stream_id);
    if (t == NULL) {
        return;
    }

    if (ev->type == WAKEUP_EV_EXEC_OUTPUT) {
        append_sliding_log(t, ev->data, ev->len);
        if (!t->stream_mode) {
            if (ev->kind == (uint8_t) OPSLET_KIND_STDERR) {
                append_bounded_buf(&t->stderr_buf, &t->stderr_len, &t->stderr_cap,
                                   &t->truncated, ev->data, ev->len);
            } else {
                append_bounded_buf(&t->stdout_buf, &t->stdout_len, &t->stdout_cap,
                                   &t->truncated, ev->data, ev->len);
            }
        } else {
            transport_channel_t *ch = transport_mgr_find_channel(t->channel_id);
            if (ch != NULL && ch->can_stream) {
                opslet_frame_hdr_t hdr;
                hdr.ver = OPSLET_PROTO_VER;
                hdr.flags = 0u;
                hdr.kind = ev->kind;
                hdr.stream_id = t->stream_id;
                hdr.seq = t->next_seq++;
                hdr.len = (uint32_t) ev->len;
                (void) transport_mgr_send_frame(t->channel_id, &hdr, ev->data);
            }
        }
    } else if (ev->type == WAKEUP_EV_EXEC_EXIT) {
        uint64_t now_ms = pal_time_ms();
        uint64_t duration_ms = (now_ms >= t->start_ms) ? (now_ms - t->start_ms) : 0ULL;

        if (t->worker != NULL) {
            (void) pal_thread_join(t->worker);
            t->worker = NULL;
        }
        if (t->stdin_q != NULL) {
            exec_stdin_q_destroy(t->stdin_q);
            t->stdin_q = NULL;
        }
        if (t->proc != NULL) {
            pal_proc_destroy(t->proc);
            t->proc = NULL;
        }
        if (t->tmp_script_path[0] != '\0') {
            if (pal_file_remove(t->tmp_script_path) == 0 || errno == ENOENT) {
                t->tmp_script_path[0] = '\0';
            }
        }

        t->state = EXEC_STATE_EXITED;
        t->exited_ms = now_ms;
        t->exit_code = ev->exit_code;
        if (t->timed_out) {
            opslet_snprintf(t->reason, sizeof(t->reason), "%s", "timeout");
        } else if (t->killed) {
            opslet_snprintf(t->reason, sizeof(t->reason), "%s", "killed");
        } else if (ev->err != 0) {
            opslet_snprintf(t->reason, sizeof(t->reason), "%s", "error");
        } else {
            opslet_snprintf(t->reason, sizeof(t->reason), "%s", "ok");
        }

        OPSLET_LOGI("exec", "task exited task_id=%s exit_code=%d reason=%s duration_ms=%llu",
                    t->task_id, t->exit_code, t->reason,
                    (unsigned long long) duration_ms);

        if (t->stream_mode) {
            transport_channel_t *ch = transport_mgr_find_channel(t->channel_id);
            if (ch != NULL && ch->can_stream) {
                opslet_frame_hdr_t eof_hdr;
                char exit_data[200];

                eof_hdr.ver = OPSLET_PROTO_VER;
                eof_hdr.flags = OPSLET_FLAG_EOF;
                eof_hdr.kind = (uint8_t) OPSLET_KIND_STDOUT;
                eof_hdr.stream_id = t->stream_id;
                eof_hdr.seq = t->next_seq++;
                eof_hdr.len = 0u;
                (void) transport_mgr_send_frame(t->channel_id, &eof_hdr, NULL);

                opslet_snprintf(exit_data, sizeof(exit_data),
                         "{\"task_id\":\"%s\",\"stream_id\":%u,\"exit_code\":%d,"
                         "\"reason\":\"%s\",\"duration_ms\":%llu}",
                         t->task_id, (unsigned) t->stream_id, t->exit_code,
                         t->reason, (unsigned long long) duration_ms);
                (void) dispatcher_send_event(t->channel_id, "exec.exit", exit_data);
            }
        } else {
            if (t->channel_id != 0u && transport_mgr_find_channel(t->channel_id) != NULL) {
                opslet_jbuf_t jb;
                char *data;

                opslet_jbuf_init(&jb);
                (void) opslet_jbuf_append_cstr(&jb, "{\"task_id\":");
                (void) opslet_jbuf_append_json_cstr(&jb, t->task_id);
                (void) opslet_jbuf_append_cstr(&jb, ",\"status\":\"exited\",\"exit_code\":");
                (void) opslet_jbuf_append_i64(&jb, t->exit_code);
                (void) opslet_jbuf_append_cstr(&jb, ",\"reason\":");
                (void) opslet_jbuf_append_json_cstr(&jb, t->reason);
                (void) opslet_jbuf_append_cstr(&jb, ",\"stdout\":");
                if (t->stdout_buf != NULL && t->stdout_len > 0u) {
                    (void) jbuf_append_json_sanitized_bytes(&jb, t->stdout_buf, t->stdout_len);
                } else {
                    (void) opslet_jbuf_append_cstr(&jb, "\"\"");
                }
                (void) opslet_jbuf_append_cstr(&jb, ",\"stderr\":");
                if (t->stderr_buf != NULL && t->stderr_len > 0u) {
                    (void) jbuf_append_json_sanitized_bytes(&jb, t->stderr_buf, t->stderr_len);
                } else {
                    (void) opslet_jbuf_append_cstr(&jb, "\"\"");
                }
                (void) opslet_jbuf_append_cstr(&jb, ",\"truncated\":");
                (void) opslet_jbuf_append_bool(&jb, t->truncated);
                (void) opslet_jbuf_append_char(&jb, '}');

                data = opslet_jbuf_detach(&jb, NULL);
                if (data != NULL) {
                    if (dispatcher_send_resp_ok(t->channel_id, t->req_id, "exec.run", data) != 0) {
                        (void) dispatcher_send_resp_err(t->channel_id, t->req_id, "exec.run",
                                                        OPSLET_ERR_INTERNAL_ERROR,
                                                        "failed to encode exec response");
                    }
                    free(data);
                } else {
                    (void) dispatcher_send_resp_err(t->channel_id, t->req_id, "exec.run",
                                                    OPSLET_ERR_INTERNAL_ERROR, "out of memory");
                }
            }

            /* Sync capture buffers no longer needed; keep log_buf for exec.log */
            free(t->stdout_buf);
            t->stdout_buf = NULL;
            t->stdout_len = 0u;
            t->stdout_cap = 0u;
            free(t->stderr_buf);
            t->stderr_buf = NULL;
            t->stderr_len = 0u;
            t->stderr_cap = 0u;
        }
    }
}

void exec_mgr_on_channel_close(uint64_t ch_id) {
    size_t i;
    for (i = 0; i < EXEC_SLOT_POOL_SIZE; i++) {
        exec_task_t *t = &g_exec.slots[i];
        if (t->in_use && t->channel_id == ch_id) {
            t->channel_id = 0u;
            OPSLET_LOGD("exec", "channel closed task_id=%s channel=%llu",
                        t->task_id, (unsigned long long) ch_id);
        }
    }
}

/* Periodic sweep (200 ms): enforce per-task execution deadlines and expire
 * exited task logs after EXEC_RETAIN_MS. */
void exec_mgr_tick(uint64_t now_ms) {
    size_t i;
    if (now_ms - g_exec.last_tick_ms < 200ULL) {
        return;
    }
    g_exec.last_tick_ms = now_ms;

    for (i = 0; i < EXEC_SLOT_POOL_SIZE; i++) {
        exec_task_t *t = &g_exec.slots[i];
        if (!t->in_use) {
            continue;
        }
        if (t->state == EXEC_STATE_RUNNING) {
            if (!t->timed_out && !pal_flag_get(&t->proc_exited) &&
                now_ms >= t->deadline_ms && t->proc != NULL) {
                t->timed_out = true;
                OPSLET_LOGW("exec", "task timeout killed task_id=%s channel=%llu",
                            t->task_id, (unsigned long long) t->channel_id);
                (void) pal_proc_kill_tree(t->proc);
                exec_stdin_q_abort(t->stdin_q);
            }
        } else if (t->state == EXEC_STATE_EXITED) {
            if (t->tmp_script_path[0] != '\0') {
                if (pal_file_remove(t->tmp_script_path) == 0 || errno == ENOENT) {
                    t->tmp_script_path[0] = '\0';
                }
            }
            if (now_ms >= t->exited_ms && (now_ms - t->exited_ms) >= EXEC_RETAIN_MS) {
                OPSLET_LOGD("exec", "reclaimed task_id=%s", t->task_id);
                task_free_resources(t);
            }
        }
    }
}

void exec_mgr_shutdown(void) {
    size_t i;
    uint32_t cleaned = 0u;

    exec_worker_set_shutting_down(true);

    /* Kill all running child process trees first so workers unblock promptly */
    for (i = 0; i < EXEC_SLOT_POOL_SIZE; i++) {
        exec_task_t *t = &g_exec.slots[i];
        if (t->in_use && t->state == EXEC_STATE_RUNNING && t->proc != NULL) {
            (void) pal_proc_kill_tree(t->proc);
            exec_stdin_q_abort(t->stdin_q);
        }
    }

    /* Join all workers and clean up temp scripts and memory */
    for (i = 0; i < EXEC_SLOT_POOL_SIZE; i++) {
        if (g_exec.slots[i].in_use) {
            task_free_resources(&g_exec.slots[i]);
            cleaned++;
        }
    }

    OPSLET_LOGD("exec", "shutdown cleaned_tasks=%u", (unsigned) cleaned);
}
