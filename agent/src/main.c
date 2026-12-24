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

#include "mongoose.h"

#ifdef _WIN32
#include "win_service.h"
#include <windows.h>
#endif

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RELOAD_DRAIN_DEFAULT_MS  3000ULL
#define RELOAD_DRAIN_REV_HTTP_MS 5000ULL
#define RELOAD_DRAIN_GRACE_MS    50ULL

#ifdef _WIN32
static volatile LONG g_running = 1;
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

    bool                    pending_confirm;
    uint32_t                confirm_timeout_sec;
    uint64_t                confirm_deadline_ms;

    uint64_t                reload_count;
    char                    last_reload_status[24];
} agent_reload_ctx_t;

static agent_reload_ctx_t g_rl;

/* Handle SIGINT/SIGTERM by clearing g_running for orderly event-loop shutdown. */
static void signal_handler(int signo) {
    (void) signo;
    agent_request_stop();
}

#ifndef _WIN32
static void sighup_handler(int signo) {
    (void) signo;
    g_sighup_pending = 1;
}
#endif

static void install_signal_handlers(void) {
#ifdef _WIN32
    (void) signal(SIGINT, signal_handler);
    (void) signal(SIGTERM, signal_handler);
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
            snprintf(out, cap, "%s", colon + 2);
            return;
        }
    }
    snprintf(out, cap, "%.*s", (int) (cap - 1u), raw);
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
            fprintf(stderr, "error: %s\n",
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

    if (g_rl.draining || g_rl.reload_requested || g_rl.rollback_requested) {
        *out_err_code = OPSLET_ERR_BUSY;
        snprintf(err_buf, err_cap, "reload already in progress");
        return -1;
    }
    if (g_rl.pending_confirm) {
        *out_err_code = OPSLET_ERR_CONFLICT;
        snprintf(err_buf, err_cap, "previous reload awaiting confirmation");
        return -1;
    }

    active_tasks = dispatcher_active_tasks();
    active_xfers = dispatcher_reload_busy_xfers();
    if (!force && (active_tasks > 0u || active_xfers > 0u)) {
        *out_err_code = OPSLET_ERR_BUSY;
        snprintf(err_buf, err_cap,
                 "active tasks (%u) or file transfers (%u) in progress; retry with force=true",
                 (unsigned) active_tasks, (unsigned) active_xfers);
        return -1;
    }

    if (agent_preflight_config(g_rl.saved_argc, g_rl.saved_argv,
                               &new_cfg, &new_tls, err_buf, err_cap) != 0) {
        *out_err_code = OPSLET_ERR_BAD_REQUEST;
        if (err_buf != NULL && err_cap > 0u && err_buf[0] == '\0') {
            snprintf(err_buf, err_cap, "configuration validation failed");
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
        snprintf(g_rl.last_reload_status, sizeof(g_rl.last_reload_status), "%s", "ok");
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
                         char *err_buf,
                         size_t err_cap) {
    memset(rt, 0, sizeof(*rt));
    if (err_buf != NULL && err_cap > 0u) {
        err_buf[0] = '\0';
    }

    mg_mgr_init(&rt->mgr);
    rt->mgr_started = true;
    if (opslet_mgr_apply_dns(&rt->mgr, cfg->dns_server, rt->dns_url, sizeof(rt->dns_url)) != 0) {
        OPSLET_LOGE("agent", "failed to configure DNS server");
        if (err_buf != NULL && err_cap > 0u) {
            snprintf(err_buf, err_cap, "failed to configure DNS server");
        }
        runtime_teardown(rt);
        return -1;
    }

#if OPSLET_ENABLE_EXEC
    if (wakeup_init(&rt->mgr, on_wakeup_event, on_wakeup_can_consume, NULL) != 0) {
        OPSLET_LOGE("agent", "failed to initialize wakeup bridge");
        if (err_buf != NULL && err_cap > 0u) {
            snprintf(err_buf, err_cap, "failed to initialize wakeup bridge");
        }
        runtime_teardown(rt);
        return -1;
    }
    rt->wakeup_started = true;
#endif

    if (dispatcher_init_ex(cfg, preserve_process_state, preserve_nonce_cache) != 0) {
        OPSLET_LOGE("agent", "failed to initialize dispatcher");
        if (err_buf != NULL && err_cap > 0u) {
            snprintf(err_buf, err_cap, "failed to initialize dispatcher");
        }
        runtime_teardown(rt);
        return -1;
    }
    dispatcher_set_reload_callbacks(handle_reload_req_cb, handle_reload_confirm_cb);
    sync_dispatcher_reload_status();

#if OPSLET_ENABLE_EXEC
    if (exec_mgr_init(cfg) != 0) {
        OPSLET_LOGE("agent", "failed to initialize exec manager");
        if (err_buf != NULL && err_cap > 0u) {
            snprintf(err_buf, err_cap, "failed to initialize exec manager");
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
            snprintf(err_buf, err_cap, "failed to initialize file transfer engine");
        }
        runtime_teardown(rt);
        return -1;
    }
    rt->file_started = true;
#endif

    if (transport_mgr_init(&rt->mgr, cfg, tls) != 0) {
        OPSLET_LOGE("agent", "failed to initialize transport");
        if (err_buf != NULL && err_cap > 0u) {
            char trans_buf[64];
            if (cfg->listen_addr[0] != '\0') {
                char listen_safe[128];
                opslet_log_redact_url(cfg->listen_addr, listen_safe, sizeof(listen_safe));
                snprintf(err_buf, err_cap,
                         "failed to initialize transport (transports=%s, listen=%s)",
                         opslet_transports_format(cfg->transports, trans_buf, sizeof(trans_buf)),
                         listen_safe);
            } else {
                snprintf(err_buf, err_cap,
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

    if (g_rl.draining || g_rl.reload_requested || g_rl.rollback_requested) {
        OPSLET_LOGW("agent", "SIGHUP reload ignored: reload already in progress");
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
    snprintf(g_rl.last_reload_status, sizeof(g_rl.last_reload_status), "%s", "none");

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
        printf("config ok (config=%s, transports=%s, tls=%s)\n",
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
    if (runtime_start(&rt, &g_rl.active_cfg, &g_rl.active_tls, false, false,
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

            if (g_rl.draining) {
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
                    OPSLET_LOGW("agent", "reload drain timeout reached (%llu ms); proceeding with reinit",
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
            break;
        }

        if (g_rl.reload_requested && g_rl.has_pending) {
            bool token_same = (strcmp(g_rl.active_cfg.token, g_rl.pending_cfg.token) == 0);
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

            /* Preserve existing HTTP anti-replay cache during init so immediate
             * rollback on runtime_start() failure keeps the old token's cache intact. */
            if (runtime_start(&rt, &g_rl.active_cfg, &g_rl.active_tls, true, true,
                              NULL, 0u) == 0) {
                char trans_buf[64];
                if (!token_same) {
                    dispatcher_reset_nonce_cache();
                }
                g_rl.reload_count++;
                if (confirm_sec > 0u) {
                    g_rl.pending_confirm = true;
                    g_rl.confirm_timeout_sec = confirm_sec;
                    g_rl.confirm_deadline_ms = pal_time_ms() + (uint64_t) confirm_sec * 1000ULL;
                    snprintf(g_rl.last_reload_status, sizeof(g_rl.last_reload_status),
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
                    snprintf(g_rl.last_reload_status, sizeof(g_rl.last_reload_status), "%s", "ok");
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
            snprintf(g_rl.last_reload_status, sizeof(g_rl.last_reload_status), "%s", "rolled_back");
            opslet_log_set_level(g_rl.active_cfg.log_level);

            err_buf[0] = '\0';
            if (runtime_start(&rt, &g_rl.active_cfg, &g_rl.active_tls, true, true,
                              err_buf, sizeof(err_buf)) != 0) {
                OPSLET_LOGE("agent", "fatal: immediate rollback initialization also failed; exiting");
                if (on_error != NULL) {
                    char fatal_msg[448];
                    snprintf(fatal_msg, sizeof(fatal_msg),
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
            bool token_same = (strcmp(g_rl.active_cfg.token, g_rl.rollback_cfg.token) == 0);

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
            snprintf(g_rl.last_reload_status, sizeof(g_rl.last_reload_status), "%s", "rolled_back");
            opslet_log_set_level(g_rl.active_cfg.log_level);

            err_buf[0] = '\0';
            if (runtime_start(&rt, &g_rl.active_cfg, &g_rl.active_tls, true, true,
                              err_buf, sizeof(err_buf)) != 0) {
                OPSLET_LOGE("agent", "fatal: timeout rollback initialization failed; exiting");
                if (on_error != NULL) {
                    char fatal_msg[448];
                    snprintf(fatal_msg, sizeof(fatal_msg),
                             "fatal: timeout rollback initialization failed: %s",
                             err_buf[0] != '\0' ? err_buf : "runtime initialization failed");
                    on_error(fatal_msg, cb_ctx);
                }
                exit_code = 1;
                break;
            }
            if (!token_same) {
                dispatcher_reset_nonce_cache();
            }
            sync_dispatcher_reload_status();
            OPSLET_LOGW("agent", "rolled back to previous in-memory config");
            continue;
        }
    }

    if (exit_code == 0) {
        OPSLET_LOGI("agent", "shutdown requested, stopping");
    }

    runtime_teardown(&rt);
    dispatcher_shutdown();
    clear_pending_slot();
    clear_rollback_slot();
    transport_tls_bundle_free(&g_rl.active_tls);
    wipe_config_all(&g_rl.active_cfg);

    if (exit_code == 0) {
        OPSLET_LOGI("agent", "stopped");
    }
    /* Safe now: every worker thread has been joined inside the calls above. */
    opslet_log_shutdown();

    return exit_code;
}

int main(int argc, char **argv) {
    int saved_argc = 0;
    char **saved_argv = NULL;
    int exit_code = 0;

    if (pal_args_utf8_init(argc, argv, &saved_argc, &saved_argv) != 0) {
        fprintf(stderr, "error: out of memory while decoding command-line arguments\n");
        return 1;
    }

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
    return exit_code;
}
