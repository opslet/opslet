/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef _WIN32
#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#else
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif
#endif

#include "config.h"
#include "dispatcher.h"
#include "opslet/fmt.h"
#include "opslet/config_defs.h"
#include "opslet/dns.h"
#include "opslet/log.h"
#include "opslet/pal.h"
#include "opslet/protocol.h"
#include "opslet/sec.h"
#include "opslet/util.h"
#include "transport/transport_mgr.h"

#if OPSLET_ENABLE_EXEC
#include "exec/exec_mgr.h"
#include "wakeup.h"
#endif
#if OPSLET_ENABLE_FILE_XFER
#include "file/file_xfer.h"
#if OPSLET_ENABLE_HTTP_SERVER
#include "file/file_http.h"
#endif
#endif

#include "opslet/mg.h"

#ifdef _WIN32
#include "win_service.h"
#include <windows.h>
#endif

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RELOAD_DRAIN_DEFAULT_MS  3000ULL
#define RELOAD_DRAIN_REV_HTTP_MS 5000ULL
#define RELOAD_DRAIN_GRACE_MS    50ULL

#define RESTART_PROBE_CONFIG_TIMEOUT_MS 10000u
#define RESTART_PROBE_HELP_TIMEOUT_MS   3000u
#ifdef _WIN32
#define RESTART_PROBE_HELP_BUF_CAP      16384u
#endif
#define OPSLET_EXIT_RESTART             75
#ifdef _WIN32
#define WIN_LISTEN_RETRY_TOTAL_MS       5000ULL
#define WIN_LISTEN_RETRY_STEP_MS        200u
#define WIN_CTRL_SHUTDOWN_WAIT_MS       5000u
#endif

/* Startup-cached canonical executable path (independent of g_rl so agent_run_core
 * memset(&g_rl, 0, ...) never clears it). */
static char g_saved_exe_path[1024];

#ifdef _WIN32
static volatile LONG g_running = 1;
static HANDLE g_shutdown_done_event = NULL;
static bool g_ctrl_handler_installed = false;
#else
static volatile sig_atomic_t g_running = 1;
static volatile sig_atomic_t g_sighup_pending = 0;
#endif

typedef void (*agent_ready_fn)(void *ctx);
typedef void (*agent_error_fn)(const char *msg, void *ctx);

static bool agent_is_running(void) {
#ifdef _WIN32
    return InterlockedCompareExchange(&g_running, 0, 0) != 0;
#else
    return g_running != 0;
#endif
}

static void agent_request_stop(void) {
#ifdef _WIN32
    InterlockedExchange(&g_running, 0);
#else
    g_running = 0;
#endif
}

typedef struct {
    int                     saved_argc;
    char                  **saved_argv;

    opslet_config_t         active_cfg;
    transport_tls_bundle_t  active_tls;

    bool                    has_pending;
    opslet_config_t         pending_cfg;
    transport_tls_bundle_t  pending_tls;
    uint32_t                pending_confirm_timeout_sec;

    bool                    has_rollback;
    opslet_config_t         rollback_cfg;
    transport_tls_bundle_t  rollback_tls;

    bool                    draining;
    uint64_t                drain_start_ms;
    uint64_t                drain_quiet_since_ms;
    bool                    drain_saw_rev_http;

    bool                    reload_requested;
    bool                    rollback_requested;
    bool                    restart_probing;
    bool                    restart_requested;

    bool                    pending_confirm;
    uint32_t                confirm_timeout_sec;
    uint64_t                confirm_deadline_ms;

    uint64_t                reload_count;
    char                    last_reload_status[24];
} agent_reload_ctx_t;

static agent_reload_ctx_t g_rl;

typedef struct {
    pal_mutex_t      *mu;
    pal_thread_t     *thread;
    pal_atomic_flag_t cancel_flag;
    bool              done;
    bool              ok;
    int               err_code;
    uint64_t          ch_id;
    char              req_id[65];
    bool              force;
    bool              win_service_mode;
    int               saved_argc;
    char            **saved_argv;
    char              exe_path[1024];
    char              err_msg[OPSLET_MAX_ERR_MSG_LEN + 1u];
} agent_restart_probe_t;

static agent_restart_probe_t g_restart_probe;

/* Handle SIGINT/SIGTERM by clearing g_running for orderly event-loop shutdown. */
static void signal_handler(int signo) {
    (void) signo;
    agent_request_stop();
}

#ifdef _WIN32
/* Handle Win32 console control events in foreground mode (service mode enters
 * win_service_run() directly and never installs this handler). */
static BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) {
    switch (ctrl_type) {
        case CTRL_C_EVENT:
        case CTRL_BREAK_EVENT:
            agent_request_stop();
            return TRUE;

        case CTRL_CLOSE_EVENT:
        case CTRL_LOGOFF_EVENT:
        case CTRL_SHUTDOWN_EVENT: {
            HANDLE done_ev = g_shutdown_done_event;
            agent_request_stop();
            /* For close/logoff/shutdown, Windows terminates the process as soon
             * as the handler returns; wait for main() to finish graceful teardown. */
            if (done_ev != NULL) {
                (void) WaitForSingleObject(done_ev, (DWORD) WIN_CTRL_SHUTDOWN_WAIT_MS);
            }
            return TRUE;
        }

        default:
            return FALSE;
    }
}

static void uninstall_signal_handlers(void) {
    if (g_shutdown_done_event != NULL) {
        /* Signal BEFORE SetConsoleCtrlHandler(..., FALSE): Windows holds its
         * internal console handler lock while invoking console_ctrl_handler(),
         * so removing the handler first would deadlock against an in-flight
         * close/logoff/shutdown wait. Keep the handle open until process exit
         * so a concurrent handler thread never waits on a closed handle. */
        (void) SetEvent(g_shutdown_done_event);
    }
    if (g_ctrl_handler_installed) {
        (void) SetConsoleCtrlHandler(console_ctrl_handler, FALSE);
        g_ctrl_handler_installed = false;
    }
}
#else
static void sighup_handler(int signo) {
    (void) signo;
    g_sighup_pending = 1;
}
#endif

static void install_signal_handlers(void) {
#ifdef _WIN32
    (void) signal(SIGINT, signal_handler);
    (void) signal(SIGTERM, signal_handler);
    if (g_shutdown_done_event == NULL) {
        g_shutdown_done_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    }
    if (SetConsoleCtrlHandler(console_ctrl_handler, TRUE)) {
        g_ctrl_handler_installed = true;
    }
#else
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    (void) sigemptyset(&sa.sa_mask);
    (void) sigaction(SIGPIPE, &sa, NULL);

    sa.sa_handler = signal_handler;
    (void) sigaction(SIGINT, &sa, NULL);
    (void) sigaction(SIGTERM, &sa, NULL);

    sa.sa_handler = sighup_handler;
    (void) sigaction(SIGHUP, &sa, NULL);

    /* Ensure SIGCHLD is at SIG_DFL so waitpid() inside pal_run_probe() never
     * hits ECHILD if a parent supervisor started opslet with SIGCHLD ignored. */
    sa.sa_handler = SIG_DFL;
    (void) sigaction(SIGCHLD, &sa, NULL);
#endif
}

#if OPSLET_ENABLE_EXEC
static bool on_wakeup_can_consume(const wakeup_event_t *ev, void *user_data) {
    (void) user_data;
    return exec_mgr_can_consume_wakeup(ev);
}

static void on_wakeup_event(const wakeup_event_t *ev, void *user_data) {
    (void) user_data;
    exec_mgr_on_wakeup(ev);
}
#endif

static void wipe_config_all(opslet_config_t *cfg) {
    if (cfg != NULL) {
        opslet_sec_wipe(cfg, sizeof(*cfg));
    }
}

static void clear_pending_slot(void) {
    if (g_rl.has_pending) {
        transport_tls_bundle_free(&g_rl.pending_tls);
        wipe_config_all(&g_rl.pending_cfg);
        g_rl.has_pending = false;
    }
    g_rl.pending_confirm_timeout_sec = 0u;
}

static void clear_rollback_slot(void) {
    if (g_rl.has_rollback) {
        transport_tls_bundle_free(&g_rl.rollback_tls);
        wipe_config_all(&g_rl.rollback_cfg);
        g_rl.has_rollback = false;
    }
}

static void sync_dispatcher_reload_status(void) {
    dispatcher_set_reload_status(g_rl.reload_count,
                                 g_rl.last_reload_status,
                                 g_rl.pending_confirm,
                                 g_rl.confirm_deadline_ms);
}

/* Format an error into a bounded RPC err_msg buffer, prioritizing the core
 * error description when a long file path prefix would otherwise crowd it out. */
static void format_rpc_err_msg(const char *raw, char *out, size_t cap) {
    size_t len;
    if (out == NULL || cap == 0u) {
        return;
    }
    if (raw == NULL || raw[0] == '\0') {
        out[0] = '\0';
        return;
    }
    len = strlen(raw);
    if (len < cap) {
        memcpy(out, raw, len + 1u);
        return;
    }
    {
        const char *colon = strstr(raw, ": ");
        if (colon != NULL && strlen(colon + 2) > 0u && strlen(colon + 2) < cap) {
            opslet_snprintf(out, cap, "%s", colon + 2);
            return;
        }
    }
    opslet_snprintf(out, cap, "%.*s", (int) (cap - 1u), raw);
}

/* Extract the first non-empty line from probe stderr, sanitize control bytes,
 * and bound it to the protocol error message limit. */
static void extract_probe_err_line(const char *raw, char *out, size_t cap) {
    char line[384];
    const char *p = raw;
    size_t len = 0u;

    if (out == NULL || cap == 0u) {
        return;
    }
    out[0] = '\0';
    if (p == NULL) {
        return;
    }
    while (*p == '\r' || *p == '\n' || *p == ' ' || *p == '\t') {
        p++;
    }
    if (*p == '\0') {
        return;
    }
    while (p[len] != '\0' && p[len] != '\r' && p[len] != '\n' && len + 1u < sizeof(line)) {
        line[len] = p[len];
        len++;
    }
    while (len > 0u && (line[len - 1u] == ' ' || line[len - 1u] == '\t')) {
        len--;
    }
    line[len] = '\0';
    opslet_log_sanitize_inplace(line, len);
    format_rpc_err_msg(line, out, cap);
}

static const char *agent_restart_mode_name(bool win_service_mode) {
#ifdef _WIN32
    return win_service_mode ? "win_service" : "win_spawn";
#else
    (void) win_service_mode;
    return "execv";
#endif
}

static void restart_probe_worker(void *arg) {
    agent_restart_probe_t *p = (agent_restart_probe_t *) arg;
    const char **probe_argv = NULL;
    size_t argc_count;
    int i;
    char err_buf[1024];
    char probe_err[256];
    int exit_code = -1;
    int rc;
    bool ok = false;
    int err_code = OPSLET_ERR_BAD_REQUEST;
    char final_err[OPSLET_MAX_ERR_MSG_LEN + 1u];

    final_err[0] = '\0';

    /* 1. Build [exe_path, "--check-config", saved_argv[1..], NULL] preserving
     * all original arguments verbatim so values like "--token -V" stay intact. */
    argc_count = (p->saved_argc > 1) ? (size_t) (p->saved_argc - 1) : 0u;
    probe_argv = (const char **) calloc(argc_count + 3u, sizeof(const char *));
    if (probe_argv == NULL) {
        err_code = OPSLET_ERR_INTERNAL_ERROR;
        opslet_snprintf(final_err, sizeof(final_err), "out of memory allocating probe arguments");
        goto finish;
    }
    probe_argv[0] = p->exe_path;
    probe_argv[1] = "--check-config";
    for (i = 1; i < p->saved_argc; i++) {
        probe_argv[1 + i] = p->saved_argv[i];
    }
    probe_argv[2u + argc_count] = NULL;

    rc = pal_run_probe(p->exe_path, probe_argv, RESTART_PROBE_CONFIG_TIMEOUT_MS,
                       &p->cancel_flag,
                       NULL, 0u, err_buf, sizeof(err_buf),
                       &exit_code, probe_err, sizeof(probe_err));
    free(probe_argv);
    probe_argv = NULL;

    if (rc == PAL_PROBE_CANCELED) {
        opslet_snprintf(final_err, sizeof(final_err), "restart canceled by shutdown");
        goto finish;
    }
    if (rc == PAL_PROBE_TIMEOUT) {
        opslet_snprintf(final_err, sizeof(final_err), "target binary --check-config timed out");
        goto finish;
    }
    if (rc != PAL_PROBE_OK) {
        extract_probe_err_line(probe_err, final_err, sizeof(final_err));
        if (final_err[0] == '\0') {
            opslet_snprintf(final_err, sizeof(final_err), "failed to execute target binary for preflight");
        }
        goto finish;
    }
    if (exit_code != 0) {
        extract_probe_err_line(err_buf, final_err, sizeof(final_err));
        if (final_err[0] == '\0') {
            opslet_snprintf(final_err, sizeof(final_err),
                     "target binary --check-config failed (exit %d)", exit_code);
        }
        goto finish;
    }

#ifdef _WIN32
    if (p->win_service_mode) {
        const char *help_argv[3];
        char *help_buf = NULL;
        char scm_err[256];
        bool has_win_service = false;

        /* 2a. Verify target binary supports --win-service.
         * Heap-allocate 16 KiB so full --help output (~3.4 KiB+) is never truncated
         * and the probe thread stack remains small. */
        help_buf = (char *) malloc(RESTART_PROBE_HELP_BUF_CAP);
        if (help_buf == NULL) {
            err_code = OPSLET_ERR_INTERNAL_ERROR;
            opslet_snprintf(final_err, sizeof(final_err), "out of memory allocating help probe buffer");
            goto finish;
        }
        help_buf[0] = '\0';

        help_argv[0] = p->exe_path;
        help_argv[1] = "--help";
        help_argv[2] = NULL;
        err_buf[0] = '\0';
        probe_err[0] = '\0';
        exit_code = -1;

        rc = pal_run_probe(p->exe_path, help_argv, RESTART_PROBE_HELP_TIMEOUT_MS,
                           &p->cancel_flag,
                           help_buf, RESTART_PROBE_HELP_BUF_CAP, err_buf, sizeof(err_buf),
                           &exit_code, probe_err, sizeof(probe_err));
        has_win_service = (rc == PAL_PROBE_OK && exit_code == 0 &&
                           strstr(help_buf, "--win-service") != NULL);
        free(help_buf);
        help_buf = NULL;

        if (rc == PAL_PROBE_CANCELED) {
            opslet_snprintf(final_err, sizeof(final_err), "restart canceled by shutdown");
            goto finish;
        }
        if (!has_win_service) {
            opslet_snprintf(final_err, sizeof(final_err),
                     "target binary does not support --win-service");
            goto finish;
        }

        /* 2b. Verify Windows SCM service is enabled and configured for non-zero restart. */
        if (pal_flag_get(&p->cancel_flag)) {
            opslet_snprintf(final_err, sizeof(final_err), "restart canceled by shutdown");
            goto finish;
        }
        scm_err[0] = '\0';
        if (win_service_check_restart_ready(scm_err, sizeof(scm_err)) != 0) {
            extract_probe_err_line(scm_err, final_err, sizeof(final_err));
            if (final_err[0] == '\0') {
                opslet_snprintf(final_err, sizeof(final_err),
                         "Windows Service recovery policy is not ready for remote restart");
            }
            goto finish;
        }
    }
#endif

    ok = true;

finish:
    pal_mutex_lock(p->mu);
    p->ok = ok;
    p->err_code = err_code;
    (void) opslet_str_copy(p->err_msg, sizeof(p->err_msg), final_err);
    p->done = true;
    pal_mutex_unlock(p->mu);
}

static void agent_restart_probe_cancel_and_join(void) {
    if (!g_rl.restart_probing) {
        return;
    }
    pal_flag_set(&g_restart_probe.cancel_flag);
    if (g_restart_probe.thread != NULL) {
        (void) pal_thread_join(g_restart_probe.thread);
        g_restart_probe.thread = NULL;
    }
    if (g_restart_probe.mu != NULL) {
        pal_mutex_destroy(g_restart_probe.mu);
        g_restart_probe.mu = NULL;
    }
    g_rl.restart_probing = false;
}

static int handle_restart_req_cb(uint64_t ch_id,
                                 const char *req_id,
                                 bool force,
                                 int *out_err_code,
                                 char *err_buf,
                                 size_t err_cap) {
    uint32_t active_tasks;
    uint32_t active_xfers;

    if (g_rl.restart_probing || g_rl.draining ||
        g_rl.reload_requested || g_rl.rollback_requested || g_rl.restart_requested) {
        *out_err_code = OPSLET_ERR_BUSY;
        opslet_snprintf(err_buf, err_cap, "reload or restart already in progress");
        return -1;
    }
    if (g_rl.pending_confirm) {
        *out_err_code = OPSLET_ERR_CONFLICT;
        opslet_snprintf(err_buf, err_cap, "previous reload awaiting confirmation");
        return -1;
    }

    active_tasks = dispatcher_active_tasks();
    active_xfers = dispatcher_reload_busy_xfers();
    if (!force && (active_tasks > 0u || active_xfers > 0u)) {
        *out_err_code = OPSLET_ERR_BUSY;
        opslet_snprintf(err_buf, err_cap,
                 "active tasks (%u) or file transfers (%u) in progress; retry with force=true",
                 (unsigned) active_tasks, (unsigned) active_xfers);
        return -1;
    }

    if (g_saved_exe_path[0] == '\0') {
        *out_err_code = OPSLET_ERR_BAD_REQUEST;
        opslet_snprintf(err_buf, err_cap, "cached executable path unavailable");
        return -1;
    }
    if (pal_path_is_executable(g_saved_exe_path) != 0) {
        int saved_errno = errno;
        *out_err_code = OPSLET_ERR_BAD_REQUEST;
        opslet_snprintf(err_buf, err_cap, "target executable invalid: %s", strerror(saved_errno));
        return -1;
    }

    memset(&g_restart_probe, 0, sizeof(g_restart_probe));
    if (pal_mutex_init(&g_restart_probe.mu) != 0) {
        *out_err_code = OPSLET_ERR_INTERNAL_ERROR;
        opslet_snprintf(err_buf, err_cap, "failed to initialize restart probe mutex");
        return -1;
    }
    g_restart_probe.ch_id = ch_id;
    (void) opslet_str_copy(g_restart_probe.req_id, sizeof(g_restart_probe.req_id),
                           req_id != NULL ? req_id : "-");
    g_restart_probe.force = force;
#ifdef _WIN32
    g_restart_probe.win_service_mode = g_rl.active_cfg.win_service;
#else
    g_restart_probe.win_service_mode = false;
#endif
    g_restart_probe.saved_argc = g_rl.saved_argc;
    g_restart_probe.saved_argv = g_rl.saved_argv;
    (void) opslet_str_copy(g_restart_probe.exe_path, sizeof(g_restart_probe.exe_path),
                           g_saved_exe_path);

    if (pal_thread_create(&g_restart_probe.thread, restart_probe_worker, &g_restart_probe) != 0) {
        pal_mutex_destroy(g_restart_probe.mu);
        g_restart_probe.mu = NULL;
        *out_err_code = OPSLET_ERR_INTERNAL_ERROR;
        opslet_snprintf(err_buf, err_cap, "failed to start restart preflight thread");
        return -1;
    }

    g_rl.restart_probing = true;
    OPSLET_LOGI("agent", "restart preflight started force=%s mode=%s exe=%s",
                force ? "true" : "false",
                agent_restart_mode_name(g_restart_probe.win_service_mode),
                g_saved_exe_path);
    return 0;
}

static void agent_restart_probe_tick(void) {
    bool done = false;
    bool ok = false;
    int err_code = OPSLET_ERR_BAD_REQUEST;
    char err_msg[OPSLET_MAX_ERR_MSG_LEN + 1u];
    uint64_t ch_id;
    char req_id[65];
    bool force;
    bool win_service_mode;
    uint32_t active_tasks;
    uint32_t active_xfers;

    if (!g_rl.restart_probing) {
        return;
    }

    pal_mutex_lock(g_restart_probe.mu);
    done = g_restart_probe.done;
    if (done) {
        ok = g_restart_probe.ok;
        err_code = g_restart_probe.err_code;
        (void) opslet_str_copy(err_msg, sizeof(err_msg), g_restart_probe.err_msg);
    }
    pal_mutex_unlock(g_restart_probe.mu);

    if (!done) {
        return;
    }

    ch_id = g_restart_probe.ch_id;
    (void) opslet_str_copy(req_id, sizeof(req_id), g_restart_probe.req_id);
    force = g_restart_probe.force;
    win_service_mode = g_restart_probe.win_service_mode;

    if (g_restart_probe.thread != NULL) {
        (void) pal_thread_join(g_restart_probe.thread);
        g_restart_probe.thread = NULL;
    }
    if (g_restart_probe.mu != NULL) {
        pal_mutex_destroy(g_restart_probe.mu);
        g_restart_probe.mu = NULL;
    }
    g_rl.restart_probing = false;

    if (!agent_is_running()) {
        OPSLET_LOGI("agent", "restart preflight discarded because shutdown was requested");
        return;
    }

    if (transport_mgr_find_channel(ch_id) == NULL) {
        OPSLET_LOGW("agent", "restart preflight finished but request channel closed; aborting restart");
        return;
    }

    if (!ok) {
        OPSLET_LOGW("agent", "restart preflight failed: %s",
                    err_msg[0] != '\0' ? err_msg : "preflight failed");
        (void) dispatcher_send_resp_err(ch_id, req_id, "sys.restart",
                                        err_code != 0 ? err_code : OPSLET_ERR_BAD_REQUEST,
                                        err_msg[0] != '\0' ? err_msg : "restart preflight failed");
        return;
    }

    if (g_rl.pending_confirm) {
        (void) dispatcher_send_resp_err(ch_id, req_id, "sys.restart",
                                        OPSLET_ERR_CONFLICT,
                                        "previous reload awaiting confirmation");
        return;
    }

    active_tasks = dispatcher_active_tasks();
    active_xfers = dispatcher_reload_busy_xfers();
    if (!force && (active_tasks > 0u || active_xfers > 0u)) {
        char busy_msg[OPSLET_MAX_ERR_MSG_LEN + 1u];
        opslet_snprintf(busy_msg, sizeof(busy_msg),
                 "active tasks (%u) or file transfers (%u) in progress; retry with force=true",
                 (unsigned) active_tasks, (unsigned) active_xfers);
        (void) dispatcher_send_resp_err(ch_id, req_id, "sys.restart",
                                        OPSLET_ERR_BUSY, busy_msg);
        return;
    }

    g_rl.draining = true;
    g_rl.drain_start_ms = pal_time_ms();
    g_rl.drain_quiet_since_ms = 0u;
    g_rl.drain_saw_rev_http = false;
    g_rl.restart_requested = true;

    dispatcher_finish_restart_ok(ch_id, req_id,
                                 agent_restart_mode_name(win_service_mode),
                                 g_saved_exe_path,
                                 force, active_tasks, active_xfers);

    OPSLET_LOGI("agent", "restart scheduled force=%s mode=%s exe=%s",
                force ? "true" : "false",
                agent_restart_mode_name(win_service_mode),
                g_saved_exe_path);
}

/* Unified four-stage config parse, semantic/DNS validation, and full-backend
 * TLS PEM dry-run validation. When err_buf == NULL, prints errors to stderr. */
static int agent_preflight_config(int argc, char **argv,
                                  opslet_config_t *out_cfg,
                                  transport_tls_bundle_t *out_tls,
                                  char *err_buf, size_t err_cap) {
    char raw_err[384];
    char *target_err = (err_buf != NULL && err_cap > 0u) ? raw_err : NULL;
    size_t target_cap = (target_err != NULL) ? sizeof(raw_err) : 0u;

    memset(out_tls, 0, sizeof(*out_tls));
    opslet_config_init_defaults(out_cfg);
    raw_err[0] = '\0';

    if (opslet_config_parse_args_ex(out_cfg, argc, argv, target_err, target_cap) != 0) {
        format_rpc_err_msg(raw_err, err_buf, err_cap);
        wipe_config_all(out_cfg);
        return -1;
    }
    if (out_cfg->show_help || out_cfg->show_version) {
        return 0;
    }
    if (opslet_config_validate_ex(out_cfg, target_err, target_cap) != 0) {
        format_rpc_err_msg(raw_err, err_buf, err_cap);
        wipe_config_all(out_cfg);
        return -1;
    }
    if (transport_tls_bundle_load(out_cfg, out_tls, raw_err, sizeof(raw_err)) != 0) {
        if (err_buf != NULL && err_cap > 0u) {
            format_rpc_err_msg(raw_err, err_buf, err_cap);
        } else {
            opslet_fprintf(stderr, "error: %s\n",
                    raw_err[0] != '\0' ? raw_err : "failed to load TLS PEM files");
        }
        transport_tls_bundle_free(out_tls);
        wipe_config_all(out_cfg);
        return -1;
    }
    return 0;
}

static int handle_reload_req_cb(uint64_t ch_id,
                                bool force,
                                uint32_t confirm_timeout_sec,
                                dispatcher_reload_info_t *out_info,
                                int *out_err_code,
                                char *err_buf,
                                size_t err_cap) {
    uint32_t active_tasks;
    uint32_t active_xfers;
    opslet_config_t new_cfg;
    transport_tls_bundle_t new_tls;

    (void) ch_id;

    if (g_rl.restart_probing || g_rl.draining ||
        g_rl.reload_requested || g_rl.rollback_requested || g_rl.restart_requested) {
        *out_err_code = OPSLET_ERR_BUSY;
        opslet_snprintf(err_buf, err_cap, "reload or restart already in progress");
        return -1;
    }
    if (g_rl.pending_confirm) {
        *out_err_code = OPSLET_ERR_CONFLICT;
        opslet_snprintf(err_buf, err_cap, "previous reload awaiting confirmation");
        return -1;
    }

    active_tasks = dispatcher_active_tasks();
    active_xfers = dispatcher_reload_busy_xfers();
    if (!force && (active_tasks > 0u || active_xfers > 0u)) {
        *out_err_code = OPSLET_ERR_BUSY;
        opslet_snprintf(err_buf, err_cap,
                 "active tasks (%u) or file transfers (%u) in progress; retry with force=true",
                 (unsigned) active_tasks, (unsigned) active_xfers);
        return -1;
    }

    if (agent_preflight_config(g_rl.saved_argc, g_rl.saved_argv,
                               &new_cfg, &new_tls, err_buf, err_cap) != 0) {
        *out_err_code = OPSLET_ERR_BAD_REQUEST;
        if (err_buf != NULL && err_cap > 0u && err_buf[0] == '\0') {
            opslet_snprintf(err_buf, err_cap, "configuration validation failed");
        }
        return -1;
    }

    clear_pending_slot();
    g_rl.pending_cfg = new_cfg;
    wipe_config_all(&new_cfg);
    g_rl.pending_tls = new_tls;
    g_rl.has_pending = true;
    g_rl.pending_confirm_timeout_sec = confirm_timeout_sec;
    g_rl.draining = true;
    g_rl.drain_start_ms = pal_time_ms();
    g_rl.drain_quiet_since_ms = 0u;
    g_rl.drain_saw_rev_http = false;
    g_rl.reload_requested = true;

    if (out_info != NULL) {
        (void) opslet_str_copy(out_info->config_path, sizeof(out_info->config_path),
                               g_rl.pending_cfg.config_path);
        out_info->active_tasks = active_tasks;
        out_info->active_xfers = active_xfers;
    }
    OPSLET_LOGI("agent", "reload scheduled force=%s confirm_timeout_sec=%u config=%s",
                force ? "true" : "false",
                (unsigned) confirm_timeout_sec,
                g_rl.pending_cfg.config_path[0] != '\0' ? g_rl.pending_cfg.config_path : "<none>");
    return 0;
}

static int handle_reload_confirm_cb(bool *out_confirmed, uint64_t *out_reload_count) {
    if (g_rl.pending_confirm) {
        g_rl.pending_confirm = false;
        g_rl.confirm_timeout_sec = 0u;
        g_rl.confirm_deadline_ms = 0u;
        opslet_snprintf(g_rl.last_reload_status, sizeof(g_rl.last_reload_status), "%s", "ok");
        clear_rollback_slot();
        sync_dispatcher_reload_status();
        OPSLET_LOGI("agent", "reload confirmed reload_count=%llu",
                    (unsigned long long) g_rl.reload_count);
        if (out_confirmed != NULL) {
            *out_confirmed = true;
        }
    } else {
        if (out_confirmed != NULL) {
            *out_confirmed = false;
        }
    }
    if (out_reload_count != NULL) {
        *out_reload_count = g_rl.reload_count;
    }
    return 0;
}

typedef struct {
    struct mg_mgr mgr;
    char          dns_url[128];
    bool          mgr_started;
    bool          wakeup_started;
    bool          exec_started;
    bool          file_started;
    bool          transport_started;
} agent_runtime_t;

/* Tear down runtime subsystems in strict dependency order so no callback can
 * re-enter stopped modules and TLS PEM buffers outlive mg_mgr_free(). */
static void runtime_teardown(agent_runtime_t *rt) {
    if (rt == NULL) {
        return;
    }
#if OPSLET_ENABLE_EXEC
    if (rt->wakeup_started) {
        wakeup_set_shutting_down();
    }
    if (rt->exec_started) {
        exec_mgr_shutdown();
        rt->exec_started = false;
    }
#endif
    if (rt->transport_started) {
        transport_mgr_stop_ingress();
        transport_mgr_shutdown();
        rt->transport_started = false;
    }
    if (rt->mgr_started) {
        mg_mgr_free(&rt->mgr);
        rt->mgr_started = false;
    }
#if OPSLET_ENABLE_FILE_XFER
    if (rt->file_started) {
        file_xfer_shutdown();
        rt->file_started = false;
    }
#if OPSLET_ENABLE_HTTP_SERVER
    file_http_reset();
#endif
#endif
#if OPSLET_ENABLE_EXEC
    if (rt->wakeup_started) {
        wakeup_destroy();
        rt->wakeup_started = false;
    }
#endif
}

static int runtime_start(agent_runtime_t *rt,
                         const opslet_config_t *cfg,
                         const transport_tls_bundle_t *tls,
                         bool preserve_process_state,
                         bool preserve_nonce_cache,
                         bool *out_transport_failed,
                         char *err_buf,
                         size_t err_cap) {
    memset(rt, 0, sizeof(*rt));
    if (out_transport_failed != NULL) {
        *out_transport_failed = false;
    }
    if (err_buf != NULL && err_cap > 0u) {
        err_buf[0] = '\0';
    }

    mg_mgr_init(&rt->mgr);
    rt->mgr_started = true;
    if (opslet_mgr_apply_dns(&rt->mgr, cfg->dns_server, rt->dns_url, sizeof(rt->dns_url)) != 0) {
        OPSLET_LOGE("agent", "failed to configure DNS server");
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap, "failed to configure DNS server");
        }
        runtime_teardown(rt);
        return -1;
    }

#if OPSLET_ENABLE_EXEC
    if (wakeup_init(&rt->mgr, on_wakeup_event, on_wakeup_can_consume, NULL) != 0) {
        OPSLET_LOGE("agent", "failed to initialize wakeup bridge");
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap, "failed to initialize wakeup bridge");
        }
        runtime_teardown(rt);
        return -1;
    }
    rt->wakeup_started = true;
#endif

    if (dispatcher_init_ex(cfg, preserve_process_state, preserve_nonce_cache) != 0) {
        OPSLET_LOGE("agent", "failed to initialize dispatcher");
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap, "failed to initialize dispatcher");
        }
        runtime_teardown(rt);
        return -1;
    }
    dispatcher_set_reload_callbacks(handle_reload_req_cb, handle_reload_confirm_cb);
    dispatcher_set_restart_callback(handle_restart_req_cb);
    sync_dispatcher_reload_status();

#if OPSLET_ENABLE_EXEC
    if (exec_mgr_init(cfg) != 0) {
        OPSLET_LOGE("agent", "failed to initialize exec manager");
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap, "failed to initialize exec manager");
        }
        runtime_teardown(rt);
        return -1;
    }
    rt->exec_started = true;
#endif

#if OPSLET_ENABLE_FILE_XFER
    if (file_xfer_init(cfg) != 0) {
        OPSLET_LOGE("agent", "failed to initialize file transfer engine");
        if (err_buf != NULL && err_cap > 0u) {
            opslet_snprintf(err_buf, err_cap, "failed to initialize file transfer engine");
        }
        runtime_teardown(rt);
        return -1;
    }
    rt->file_started = true;
#endif

    if (transport_mgr_init(&rt->mgr, cfg, tls) != 0) {
        if (out_transport_failed != NULL) {
            *out_transport_failed = true;
        }
        OPSLET_LOGE("agent", "failed to initialize transport");
        if (err_buf != NULL && err_cap > 0u) {
            char trans_buf[64];
            if (cfg->listen_addr[0] != '\0') {
                char listen_safe[128];
                opslet_log_redact_url(cfg->listen_addr, listen_safe, sizeof(listen_safe));
                opslet_snprintf(err_buf, err_cap,
                         "failed to initialize transport (transports=%s, listen=%s)",
                         opslet_transports_format(cfg->transports, trans_buf, sizeof(trans_buf)),
                         listen_safe);
            } else {
                opslet_snprintf(err_buf, err_cap,
                         "failed to initialize transport (transports=%s)",
                         opslet_transports_format(cfg->transports, trans_buf, sizeof(trans_buf)));
            }
        }
        runtime_teardown(rt);
        return -1;
    }
    rt->transport_started = true;

    return 0;
}

#ifndef _WIN32
static void handle_sighup_reload(void) {
    uint32_t active_tasks;
    uint32_t active_xfers;
    opslet_config_t new_cfg;
    transport_tls_bundle_t new_tls;
    char err_msg[256];

    if (g_rl.restart_probing || g_rl.draining ||
        g_rl.reload_requested || g_rl.rollback_requested || g_rl.restart_requested) {
        OPSLET_LOGW("agent", "SIGHUP reload ignored: reload or restart already in progress");
        return;
    }
    if (g_rl.pending_confirm) {
        OPSLET_LOGW("agent", "SIGHUP reload ignored: previous reload awaiting confirmation");
        return;
    }
    active_tasks = dispatcher_active_tasks();
    active_xfers = dispatcher_reload_busy_xfers();
    if (active_tasks > 0u || active_xfers > 0u) {
        OPSLET_LOGW("agent", "SIGHUP reload skipped: active_tasks=%u active_xfers=%u",
                    (unsigned) active_tasks, (unsigned) active_xfers);
        return;
    }

    err_msg[0] = '\0';
    if (agent_preflight_config(g_rl.saved_argc, g_rl.saved_argv,
                               &new_cfg, &new_tls, err_msg, sizeof(err_msg)) != 0) {
        OPSLET_LOGE("agent", "SIGHUP reload rejected: %s",
                    err_msg[0] != '\0' ? err_msg : "configuration validation failed");
        return;
    }

    clear_pending_slot();
    g_rl.pending_cfg = new_cfg;
    wipe_config_all(&new_cfg);
    g_rl.pending_tls = new_tls;
    g_rl.has_pending = true;
    g_rl.pending_confirm_timeout_sec = 0u;
    g_rl.draining = true;
    g_rl.drain_start_ms = pal_time_ms();
    g_rl.drain_quiet_since_ms = 0u;
    g_rl.drain_saw_rev_http = false;
    g_rl.reload_requested = true;

    transport_mgr_begin_drain(0u);
    dispatcher_set_draining(true);
    OPSLET_LOGI("agent", "SIGHUP reload scheduled config=%s",
                g_rl.pending_cfg.config_path[0] != '\0' ? g_rl.pending_cfg.config_path : "<none>");
}
#endif

#ifdef _WIN32
/* Lightweight pre-scan before entering SCM or config preflight.
 * Returns true only when --win-service is present and no immediate-exit
 * foreground option (-h/--help/-V/--version/--check-config) is requested. */
static bool agent_prescan_win_service(int argc, char **argv) {
    bool saw_win_service = false;
    int i;

    for (i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0 ||
            strcmp(arg, "-V") == 0 || strcmp(arg, "--version") == 0 ||
            strcmp(arg, "--check-config") == 0) {
            return false;
        }
        if (strcmp(arg, "-c") == 0 || strcmp(arg, "--config") == 0) {
            if (i + 1 < argc) {
                i++;
            }
            continue;
        }
        if (strncmp(arg, "--config=", 9) == 0 ||
            strcmp(arg, "--tls-insecure") == 0 ||
            strcmp(arg, "--encrypt") == 0) {
            continue;
        }
        if (strcmp(arg, "--win-service") == 0) {
            saw_win_service = true;
            continue;
        }
        if (strncmp(arg, "--", 2) == 0 && strchr(arg + 2, '=') == NULL) {
            if (i + 1 < argc) {
                i++;
            }
        }
    }
    return saw_win_service;
}
#endif

static int agent_run_core(int argc, char **argv,
                          agent_ready_fn on_ready,
                          agent_error_fn on_error,
                          void *cb_ctx) {
    agent_runtime_t rt;
    char err_buf[384];
    int exit_code = 0;

    memset(&g_rl, 0, sizeof(g_rl));
    memset(&rt, 0, sizeof(rt));
    err_buf[0] = '\0';
    g_rl.saved_argc = argc;
    g_rl.saved_argv = argv;
    opslet_snprintf(g_rl.last_reload_status, sizeof(g_rl.last_reload_status), "%s", "none");

    if (agent_preflight_config(g_rl.saved_argc, g_rl.saved_argv,
                               &g_rl.active_cfg, &g_rl.active_tls,
                               on_error != NULL ? err_buf : NULL,
                               on_error != NULL ? sizeof(err_buf) : 0u) != 0) {
        if (on_error != NULL) {
            on_error(err_buf[0] != '\0' ? err_buf : "configuration validation failed", cb_ctx);
        }
        return 2;
    }
    if (g_rl.active_cfg.show_help) {
        opslet_config_print_help(g_rl.saved_argc > 0 ? g_rl.saved_argv[0] : "opslet");
        transport_tls_bundle_free(&g_rl.active_tls);
        wipe_config_all(&g_rl.active_cfg);
        return 0;
    }
    if (g_rl.active_cfg.show_version) {
        opslet_config_print_version();
        transport_tls_bundle_free(&g_rl.active_tls);
        wipe_config_all(&g_rl.active_cfg);
        return 0;
    }
    if (g_rl.active_cfg.check_config) {
        char trans_buf[64];
        opslet_printf("config ok (config=%s, transports=%s, tls=%s)\n",
               g_rl.active_cfg.config_path[0] != '\0' ? g_rl.active_cfg.config_path : "<none>",
               opslet_transports_format(g_rl.active_cfg.transports, trans_buf, sizeof(trans_buf)),
               OPSLET_TLS_BACKEND_NAME);
        transport_tls_bundle_free(&g_rl.active_tls);
        wipe_config_all(&g_rl.active_cfg);
        return 0;
    }

    /* Initialize logging after config validation but before any worker thread
     * (wakeup/exec/DNS) exists, so the internal mutex is ready for all users. */
    opslet_log_init(g_rl.active_cfg.log_level);

    err_buf[0] = '\0';
#ifdef _WIN32
    {
        bool has_listener = ((g_rl.active_cfg.transports &
                              (OPSLET_TRANS_HTTP_SRV | OPSLET_TRANS_WS_SRV)) != 0u);
        uint64_t retry_deadline = pal_time_ms() + WIN_LISTEN_RETRY_TOTAL_MS;
        int start_rc = -1;
        bool retried = false;

        for (;;) {
            bool transport_failed = false;
            err_buf[0] = '\0';
            start_rc = runtime_start(&rt, &g_rl.active_cfg, &g_rl.active_tls,
                                     false, false, &transport_failed, err_buf, sizeof(err_buf));
            if (start_rc == 0) {
                break;
            }
            dispatcher_shutdown();
            if (!has_listener || !transport_failed || !agent_is_running() ||
                pal_time_ms() >= retry_deadline) {
                break;
            }
            if (!retried) {
                OPSLET_LOGW("agent", "initial Windows listener bind failed; retrying up to %llu ms",
                            (unsigned long long) WIN_LISTEN_RETRY_TOTAL_MS);
                retried = true;
            }
            pal_sleep_ms(WIN_LISTEN_RETRY_STEP_MS);
        }
        if (start_rc != 0) {
            if (on_error != NULL && agent_is_running()) {
                on_error(err_buf[0] != '\0' ? err_buf : "failed to initialize agent runtime", cb_ctx);
            }
            transport_tls_bundle_free(&g_rl.active_tls);
            wipe_config_all(&g_rl.active_cfg);
            opslet_log_shutdown();
            return agent_is_running() ? 1 : 0;
        }
    }
#else
    if (runtime_start(&rt, &g_rl.active_cfg, &g_rl.active_tls, false, false, NULL,
                      err_buf, sizeof(err_buf)) != 0) {
        if (on_error != NULL) {
            on_error(err_buf[0] != '\0' ? err_buf : "failed to initialize agent runtime", cb_ctx);
        }
        dispatcher_shutdown();
        transport_tls_bundle_free(&g_rl.active_tls);
        wipe_config_all(&g_rl.active_cfg);
        opslet_log_shutdown();
        return 1;
    }
#endif

    {
        char trans_buf[64];
        OPSLET_LOGI("agent", "started version=%s id=%s transports=%s log_level=%s max_tasks=%u max_xfers=%u",
                    OPSLET_VERSION, g_rl.active_cfg.node_id,
                    opslet_transports_format(g_rl.active_cfg.transports, trans_buf, sizeof(trans_buf)),
                    opslet_log_level_name(opslet_log_get_level()),
                    (unsigned) g_rl.active_cfg.max_tasks, (unsigned) g_rl.active_cfg.max_xfers);
    }

    if (on_ready != NULL) {
        on_ready(cb_ctx);
    }

    /* Outer lifecycle loop supports in-process config reload and rollback
     * while keeping the same process PID intact. */
    while (agent_is_running()) {
        while (agent_is_running()) {
            uint64_t now_ms;
#if OPSLET_ENABLE_EXEC
            bool drained = false;
#endif
            int poll_ms = 50;

            if (g_rl.draining || g_rl.restart_probing) {
                poll_ms = 10;
            }
#if OPSLET_ENABLE_EXEC
            else if (wakeup_has_pending()) {
                poll_ms = 5;
            }
#endif
#if OPSLET_ENABLE_FILE_XFER && OPSLET_ENABLE_HTTP_SERVER
            if (!g_rl.draining && file_http_has_prehash_pending()) {
                poll_ms = 0;
            }
#endif
            mg_mgr_poll(&rt.mgr, poll_ms);
            now_ms = pal_time_ms();
            transport_mgr_tick(now_ms);
            if (!g_rl.draining) {
#if OPSLET_ENABLE_EXEC
                drained = wakeup_drain();
                exec_mgr_tick(now_ms);
#endif
#if OPSLET_ENABLE_FILE_XFER
                file_xfer_tick(now_ms);
#endif
#if OPSLET_ENABLE_EXEC
                if (drained && wakeup_has_pending()) {
                    /* Flush socket writes / reverse-HTTP requests immediately without sleeping */
                    mg_mgr_poll(&rt.mgr, 0);
                }
#endif
            }

#ifndef _WIN32
            if (g_sighup_pending) {
                g_sighup_pending = 0;
                handle_sighup_reload();
            }
#endif

            if (g_rl.restart_probing) {
                agent_restart_probe_tick();
            }

            if (g_rl.draining) {
                bool has_rev_http = false;
                bool tx_drained = transport_mgr_is_drained(&has_rev_http);
                uint64_t hard_cap;
                if (has_rev_http) {
                    g_rl.drain_saw_rev_http = true;
                }
                hard_cap = g_rl.drain_saw_rev_http ? RELOAD_DRAIN_REV_HTTP_MS : RELOAD_DRAIN_DEFAULT_MS;
                if (tx_drained) {
                    if (g_rl.drain_quiet_since_ms == 0u) {
                        g_rl.drain_quiet_since_ms = now_ms;
                    }
                    if (now_ms >= g_rl.drain_quiet_since_ms &&
                        (now_ms - g_rl.drain_quiet_since_ms) >= RELOAD_DRAIN_GRACE_MS) {
                        break;
                    }
                } else {
                    g_rl.drain_quiet_since_ms = 0u;
                }
                if (now_ms >= g_rl.drain_start_ms &&
                    (now_ms - g_rl.drain_start_ms) >= hard_cap) {
                    OPSLET_LOGW("agent", "%s drain timeout reached (%llu ms); proceeding",
                                g_rl.restart_requested ? "restart" : "reload",
                                (unsigned long long) hard_cap);
                    break;
                }
            } else if (g_rl.pending_confirm && now_ms >= g_rl.confirm_deadline_ms) {
                OPSLET_LOGW("agent",
                            "reload confirmation timed out after %us; rolling back to previous in-memory config",
                            (unsigned) g_rl.confirm_timeout_sec);
                g_rl.rollback_requested = true;
                break;
            }
        }

        if (!agent_is_running()) {
            g_rl.restart_requested = false;
            break;
        }

        if (g_rl.restart_requested) {
            break;
        }

        if (g_rl.reload_requested && g_rl.has_pending) {
            uint32_t confirm_sec = g_rl.pending_confirm_timeout_sec;

            g_rl.draining = false;
            g_rl.reload_requested = false;
            runtime_teardown(&rt);

            /* Preserve current active config + TLS bundle as rollback snapshot
             * strictly after mg_mgr_free() has completed inside runtime_teardown(). */
            clear_rollback_slot();
            g_rl.rollback_cfg = g_rl.active_cfg;
            g_rl.rollback_tls = g_rl.active_tls;
            g_rl.has_rollback = true;

            g_rl.active_cfg = g_rl.pending_cfg;
            g_rl.active_tls = g_rl.pending_tls;
            wipe_config_all(&g_rl.pending_cfg);
            memset(&g_rl.pending_tls, 0, sizeof(g_rl.pending_tls));
            g_rl.has_pending = false;
            g_rl.pending_confirm_timeout_sec = 0u;

            opslet_log_set_level(g_rl.active_cfg.log_level);

            /* Preserve the HTTP anti-replay cache across reloads and rollbacks;
             * entries are scoped by token digest so rotated tokens stay isolated
             * without reopening replay windows on rollback or token switch-back. */
            if (runtime_start(&rt, &g_rl.active_cfg, &g_rl.active_tls, true, true, NULL,
                              NULL, 0u) == 0) {
                char trans_buf[64];
                g_rl.reload_count++;
                if (confirm_sec > 0u) {
                    g_rl.pending_confirm = true;
                    g_rl.confirm_timeout_sec = confirm_sec;
                    g_rl.confirm_deadline_ms = pal_time_ms() + (uint64_t) confirm_sec * 1000ULL;
                    opslet_snprintf(g_rl.last_reload_status, sizeof(g_rl.last_reload_status),
                             "%s", "pending_confirm");
                    sync_dispatcher_reload_status();
                    OPSLET_LOGW("agent",
                                "reloaded count=%llu transports=%s log_level=%s; awaiting sys.reload.confirm within %us",
                                (unsigned long long) g_rl.reload_count,
                                opslet_transports_format(g_rl.active_cfg.transports, trans_buf, sizeof(trans_buf)),
                                opslet_log_level_name(opslet_log_get_level()),
                                (unsigned) confirm_sec);
                } else {
                    g_rl.pending_confirm = false;
                    g_rl.confirm_timeout_sec = 0u;
                    g_rl.confirm_deadline_ms = 0u;
                    opslet_snprintf(g_rl.last_reload_status, sizeof(g_rl.last_reload_status), "%s", "ok");
                    clear_rollback_slot();
                    sync_dispatcher_reload_status();
                    OPSLET_LOGI("agent", "reloaded count=%llu transports=%s log_level=%s",
                                (unsigned long long) g_rl.reload_count,
                                opslet_transports_format(g_rl.active_cfg.transports, trans_buf, sizeof(trans_buf)),
                                opslet_log_level_name(opslet_log_get_level()));
                }
                continue;
            }

            /* New config failed at runtime init (e.g. port already bound):
             * do NOT increment reload_count; immediately roll back to old config. */
            OPSLET_LOGE("agent", "reload runtime initialization failed; rolling back immediately");
            transport_tls_bundle_free(&g_rl.active_tls);
            wipe_config_all(&g_rl.active_cfg);

            g_rl.active_cfg = g_rl.rollback_cfg;
            g_rl.active_tls = g_rl.rollback_tls;
            wipe_config_all(&g_rl.rollback_cfg);
            memset(&g_rl.rollback_tls, 0, sizeof(g_rl.rollback_tls));
            g_rl.has_rollback = false;

            g_rl.pending_confirm = false;
            g_rl.confirm_timeout_sec = 0u;
            g_rl.confirm_deadline_ms = 0u;
            opslet_snprintf(g_rl.last_reload_status, sizeof(g_rl.last_reload_status), "%s", "rolled_back");
            opslet_log_set_level(g_rl.active_cfg.log_level);

            err_buf[0] = '\0';
            if (runtime_start(&rt, &g_rl.active_cfg, &g_rl.active_tls, true, true, NULL,
                              err_buf, sizeof(err_buf)) != 0) {
                OPSLET_LOGE("agent", "fatal: immediate rollback initialization also failed; exiting");
                if (on_error != NULL) {
                    char fatal_msg[448];
                    opslet_snprintf(fatal_msg, sizeof(fatal_msg),
                             "fatal: immediate rollback initialization failed: %s",
                             err_buf[0] != '\0' ? err_buf : "runtime initialization failed");
                    on_error(fatal_msg, cb_ctx);
                }
                exit_code = 1;
                break;
            }
            sync_dispatcher_reload_status();
            OPSLET_LOGW("agent", "rolled back to previous config after failed reload init");
            continue;
        }

        if (g_rl.rollback_requested && g_rl.has_rollback) {
            g_rl.rollback_requested = false;
            g_rl.draining = false;
            runtime_teardown(&rt);

            /* Free unconfirmed active config + TLS bundle strictly after mg_mgr_free(). */
            transport_tls_bundle_free(&g_rl.active_tls);
            wipe_config_all(&g_rl.active_cfg);

            g_rl.active_cfg = g_rl.rollback_cfg;
            g_rl.active_tls = g_rl.rollback_tls;
            wipe_config_all(&g_rl.rollback_cfg);
            memset(&g_rl.rollback_tls, 0, sizeof(g_rl.rollback_tls));
            g_rl.has_rollback = false;

            g_rl.pending_confirm = false;
            g_rl.confirm_timeout_sec = 0u;
            g_rl.confirm_deadline_ms = 0u;
            opslet_snprintf(g_rl.last_reload_status, sizeof(g_rl.last_reload_status), "%s", "rolled_back");
            opslet_log_set_level(g_rl.active_cfg.log_level);

            err_buf[0] = '\0';
            if (runtime_start(&rt, &g_rl.active_cfg, &g_rl.active_tls, true, true, NULL,
                              err_buf, sizeof(err_buf)) != 0) {
                OPSLET_LOGE("agent", "fatal: timeout rollback initialization failed; exiting");
                if (on_error != NULL) {
                    char fatal_msg[448];
                    opslet_snprintf(fatal_msg, sizeof(fatal_msg),
                             "fatal: timeout rollback initialization failed: %s",
                             err_buf[0] != '\0' ? err_buf : "runtime initialization failed");
                    on_error(fatal_msg, cb_ctx);
                }
                exit_code = 1;
                break;
            }
            sync_dispatcher_reload_status();
            OPSLET_LOGW("agent", "rolled back to previous in-memory config");
            continue;
        }
    }

    agent_restart_probe_cancel_and_join();

    {
        bool do_restart = (g_rl.restart_requested && agent_is_running());
#ifdef _WIN32
        bool win_service_mode = g_rl.active_cfg.win_service;
#endif

        if (do_restart) {
            OPSLET_LOGI("agent", "restarting process via %s exe=%s",
                        agent_restart_mode_name(
#ifdef _WIN32
                            win_service_mode
#else
                            false
#endif
                        ),
                        g_saved_exe_path);
        } else if (exit_code == 0) {
            OPSLET_LOGI("agent", "shutdown requested, stopping");
        }

        runtime_teardown(&rt);
        dispatcher_shutdown();
        clear_pending_slot();
        clear_rollback_slot();
        transport_tls_bundle_free(&g_rl.active_tls);
        wipe_config_all(&g_rl.active_cfg);

        /* Hard invariant: external stop signal always wins over restart. */
        if (do_restart && !agent_is_running()) {
            OPSLET_LOGI("agent", "external stop received during restart teardown; exiting normally");
            do_restart = false;
        }

        if (!do_restart && exit_code == 0) {
            OPSLET_LOGI("agent", "stopped");
        }
        /* Safe now: every worker and probe thread has been joined above. */
        opslet_log_shutdown();

        if (do_restart) {
#ifndef _WIN32
            if (pal_exec_self(g_saved_exe_path, g_rl.saved_argv) != 0) {
                opslet_fprintf(stderr, "error: execv('%s') failed: %s\n",
                        g_saved_exe_path, strerror(errno));
                return 1;
            }
            return 0;
#else
            if (win_service_mode) {
                /* Return dedicated non-zero service exit code without calling on_error,
                 * so SCM restarts the service automatically without writing an opslet Error. */
                return OPSLET_EXIT_RESTART;
            }
            if (pal_spawn_self_console(g_saved_exe_path,
                                       (const char *const *) g_rl.saved_argv) != 0) {
                opslet_fprintf(stderr, "error: failed to spawn restarted process '%s': %s\n",
                        g_saved_exe_path, strerror(errno));
                return 1;
            }
            return 0;
#endif
        }
    }

    return exit_code;
}

int main(int argc, char **argv) {
    int saved_argc = 0;
    char **saved_argv = NULL;
    int exit_code = 0;

    if (pal_args_utf8_init(argc, argv, &saved_argc, &saved_argv) != 0) {
        opslet_fprintf(stderr, "error: out of memory while decoding command-line arguments\n");
        return 1;
    }

    g_saved_exe_path[0] = '\0';
    (void) pal_self_exe_path(saved_argc > 0 ? saved_argv[0] : NULL,
                             g_saved_exe_path, sizeof(g_saved_exe_path));

#ifdef _WIN32
    if (agent_prescan_win_service(saved_argc, saved_argv)) {
        exit_code = win_service_run(saved_argc, saved_argv,
                                    agent_run_core, agent_request_stop);
        pal_args_utf8_free(saved_argc, saved_argv);
        return exit_code;
    }
#endif

    install_signal_handlers();
    exit_code = agent_run_core(saved_argc, saved_argv, NULL, NULL, NULL);
    pal_args_utf8_free(saved_argc, saved_argv);
#ifdef _WIN32
    uninstall_signal_handlers();
#endif
    return exit_code;
}
