/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "config.h"
#include "dispatcher.h"
#include "opslet/config_defs.h"
#include "opslet/dns.h"
#include "opslet/log.h"
#include "opslet/pal.h"
#include "opslet/sec.h"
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

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>

static volatile sig_atomic_t g_running = 1;

/* Handle SIGINT/SIGTERM by clearing g_running for orderly event-loop shutdown. */
static void signal_handler(int signo) {
    (void) signo;
    g_running = 0;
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

static void wipe_config_secrets(opslet_config_t *cfg) {
    if (cfg != NULL) {
        opslet_sec_wipe(cfg->token, sizeof(cfg->token));
        opslet_sec_wipe(cfg->mqtt_pass, sizeof(cfg->mqtt_pass));
    }
}

int main(int argc, char **argv) {
    opslet_config_t cfg;
    struct mg_mgr mgr;
    char dns_url[128];
    int u8_argc = 0;
    char **u8_argv = NULL;

    /* Ignore SIGPIPE so closed sockets/pipes surface as EPIPE instead of aborting. */
#ifndef _WIN32
    (void) signal(SIGPIPE, SIG_IGN);
#endif
    (void) signal(SIGINT, signal_handler);
    (void) signal(SIGTERM, signal_handler);

    if (pal_args_utf8_init(argc, argv, &u8_argc, &u8_argv) != 0) {
        fprintf(stderr, "error: out of memory while decoding command-line arguments\n");
        return 1;
    }

    opslet_config_init_defaults(&cfg);
    if (opslet_config_parse_args(&cfg, u8_argc, u8_argv) != 0) {
        pal_args_utf8_free(u8_argc, u8_argv);
        wipe_config_secrets(&cfg);
        return 2;
    }
    if (cfg.show_help) {
        opslet_config_print_help(u8_argc > 0 ? u8_argv[0] : "opslet");
        pal_args_utf8_free(u8_argc, u8_argv);
        wipe_config_secrets(&cfg);
        return 0;
    }
    pal_args_utf8_free(u8_argc, u8_argv);
    u8_argv = NULL;
    u8_argc = 0;

    if (cfg.show_version) {
        opslet_config_print_version();
        wipe_config_secrets(&cfg);
        return 0;
    }
    if (opslet_config_validate(&cfg) != 0) {
        wipe_config_secrets(&cfg);
        return 2;
    }

    /* Initialize logging after config validation but before any worker thread
     * (wakeup/exec/DNS) exists, so the internal mutex is ready for all users. */
    opslet_log_init(cfg.log_level);

    mg_mgr_init(&mgr);
    if (opslet_mgr_apply_dns(&mgr, cfg.dns_server, dns_url, sizeof(dns_url)) != 0) {
        OPSLET_LOGE("agent", "failed to configure DNS server");
        mg_mgr_free(&mgr);
        wipe_config_secrets(&cfg);
        opslet_log_shutdown();
        return 2;
    }

#if OPSLET_ENABLE_EXEC
    if (wakeup_init(&mgr, on_wakeup_event, on_wakeup_can_consume, NULL) != 0) {
        OPSLET_LOGE("agent", "failed to initialize wakeup bridge");
        mg_mgr_free(&mgr);
        wipe_config_secrets(&cfg);
        opslet_log_shutdown();
        return 1;
    }
#endif

    if (dispatcher_init(&cfg) != 0) {
        OPSLET_LOGE("agent", "failed to initialize dispatcher");
#if OPSLET_ENABLE_EXEC
        wakeup_destroy();
#endif
        mg_mgr_free(&mgr);
        wipe_config_secrets(&cfg);
        opslet_log_shutdown();
        return 1;
    }

#if OPSLET_ENABLE_EXEC
    if (exec_mgr_init(&cfg) != 0) {
        OPSLET_LOGE("agent", "failed to initialize exec manager");
        dispatcher_shutdown();
        wakeup_destroy();
        mg_mgr_free(&mgr);
        wipe_config_secrets(&cfg);
        opslet_log_shutdown();
        return 1;
    }
#endif

#if OPSLET_ENABLE_FILE_XFER
    if (file_xfer_init(&cfg) != 0) {
        OPSLET_LOGE("agent", "failed to initialize file transfer engine");
#if OPSLET_ENABLE_EXEC
        exec_mgr_shutdown();
#endif
        dispatcher_shutdown();
#if OPSLET_ENABLE_EXEC
        wakeup_destroy();
#endif
        mg_mgr_free(&mgr);
        wipe_config_secrets(&cfg);
        opslet_log_shutdown();
        return 1;
    }
#endif

    if (transport_mgr_init(&mgr, &cfg) != 0) {
#if OPSLET_ENABLE_FILE_XFER
        file_xfer_shutdown();
#endif
#if OPSLET_ENABLE_EXEC
        exec_mgr_shutdown();
#endif
        mg_mgr_free(&mgr);
        transport_mgr_free_tls();
        dispatcher_shutdown();
#if OPSLET_ENABLE_EXEC
        wakeup_destroy();
#endif
        wipe_config_secrets(&cfg);
        OPSLET_LOGE("agent", "failed to initialize transport");
        opslet_log_shutdown();
        return 1;
    }

    {
        char trans_buf[64];
        OPSLET_LOGI("agent", "started version=%s id=%s transports=%s log_level=%s max_tasks=%u max_xfers=%u",
                    OPSLET_VERSION, cfg.node_id,
                    opslet_transports_format(cfg.transports, trans_buf, sizeof(trans_buf)),
                    opslet_log_level_name(opslet_log_get_level()),
                    (unsigned) cfg.max_tasks, (unsigned) cfg.max_xfers);
    }

    /* Main single-threaded Mongoose event loop: shrink poll timeout when worker
     * wakeup events or incremental GET pre-hashing need immediate progress. */
    while (g_running) {
        uint64_t now_ms;
#if OPSLET_ENABLE_EXEC
        bool drained;
#endif
        int poll_ms = 50;

#if OPSLET_ENABLE_EXEC
        if (wakeup_has_pending()) {
            poll_ms = 5;
        }
#endif
#if OPSLET_ENABLE_FILE_XFER && OPSLET_ENABLE_HTTP_SERVER
        if (file_http_has_prehash_pending()) {
            poll_ms = 0;
        }
#endif
        mg_mgr_poll(&mgr, poll_ms);
#if OPSLET_ENABLE_EXEC
        drained = wakeup_drain();
#endif
        now_ms = pal_time_ms();
        transport_mgr_tick(now_ms);
#if OPSLET_ENABLE_EXEC
        exec_mgr_tick(now_ms);
#endif
#if OPSLET_ENABLE_FILE_XFER
        file_xfer_tick(now_ms);
#endif
#if OPSLET_ENABLE_EXEC
        if (drained && wakeup_has_pending()) {
            /* Flush socket writes / reverse-HTTP requests immediately without sleeping */
            mg_mgr_poll(&mgr, 0);
        }
#endif
    }

    /* The signal handler only flips g_running; shutdown logging happens here. */
    OPSLET_LOGI("agent", "shutdown requested, stopping");

    /* Graceful shutdown: stop accepting wakeups, kill/reap running task trees,
     * close transports before freeing mg_mgr and TLS PEM buffers, then wipe secrets. */
#if OPSLET_ENABLE_EXEC
    wakeup_set_shutting_down();
    exec_mgr_shutdown();
#endif
#if OPSLET_ENABLE_FILE_XFER
    file_xfer_shutdown();
#endif
    transport_mgr_shutdown();
    mg_mgr_free(&mgr);
    transport_mgr_free_tls();
#if OPSLET_ENABLE_EXEC
    wakeup_destroy();
#endif
    dispatcher_shutdown();
    wipe_config_secrets(&cfg);

    OPSLET_LOGI("agent", "stopped");
    /* Safe now: every worker thread has been joined inside the calls above. */
    opslet_log_shutdown();

    return 0;
}
