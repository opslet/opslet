/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/sec.h"
#include "transport/transport_mgr.h"

#include "opslet/config_defs.h"
#include "opslet/log.h"
#include "opslet/tls_pem.h"
#if OPSLET_ENABLE_EXEC
#include "exec/exec_mgr.h"
#endif
#if OPSLET_ENABLE_FILE_XFER
#include "file/file_xfer.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TRANSPORT_MAX_ACTIVE   4u
#define TRANSPORT_MAX_CHANNELS 64u

typedef struct {
    const transport_ops_t *active_ops[TRANSPORT_MAX_ACTIVE];
    size_t                 active_count;
    const opslet_config_t *cfg;
    transport_channel_t   *channels[TRANSPORT_MAX_CHANNELS];
    uint64_t               next_ch_id;
#if !OPSLET_TLS_NONE
    char                  *srv_ca_buf;
    size_t                 srv_ca_len;
    char                  *srv_cert_buf;
    size_t                 srv_cert_len;
    char                  *srv_key_buf;
    size_t                 srv_key_len;
    char                  *cli_ca_buf;
    size_t                 cli_ca_len;
    char                  *cli_cert_buf;
    size_t                 cli_cert_len;
    char                  *cli_key_buf;
    size_t                 cli_key_len;
#endif
} transport_mgr_state_t;

static transport_mgr_state_t g_tm;

static int start_adapter(struct mg_mgr *mgr, const opslet_config_t *cfg,
                         const transport_ops_t *ops, const char *name) {
    if (g_tm.active_count >= TRANSPORT_MAX_ACTIVE) {
        OPSLET_LOGE("agent", "too many active transports");
        return -1;
    }
    OPSLET_LOGD("agent", "initializing transport=%s", name);
    if (ops->init(mgr, cfg) != 0) {
        return -1;
    }
    g_tm.active_ops[g_tm.active_count++] = ops;
    return 0;
}

/* Initialize dual-role TLS PEM buffers (validating SEC1 secp256r1 keys under BUILTIN)
 * and start all transport adapters enabled in cfg->transports. */
int transport_mgr_init(struct mg_mgr *mgr, const opslet_config_t *cfg) {
    memset(&g_tm, 0, sizeof(g_tm));
    g_tm.cfg = cfg;
    g_tm.next_ch_id = 1u;

#if !OPSLET_TLS_NONE
    {
        char pem_err[256] = {0};
        if (opslet_tls_load_pem_file(cfg->tls_server_ca, &g_tm.srv_ca_buf, &g_tm.srv_ca_len,
                                     pem_err, sizeof(pem_err)) != 0 ||
            opslet_tls_load_pem_file(cfg->tls_server_cert, &g_tm.srv_cert_buf, &g_tm.srv_cert_len,
                                     pem_err, sizeof(pem_err)) != 0 ||
            opslet_tls_load_pem_file(cfg->tls_server_key, &g_tm.srv_key_buf, &g_tm.srv_key_len,
                                     pem_err, sizeof(pem_err)) != 0 ||
            opslet_tls_load_pem_file(cfg->tls_client_ca, &g_tm.cli_ca_buf, &g_tm.cli_ca_len,
                                     pem_err, sizeof(pem_err)) != 0 ||
            opslet_tls_load_pem_file(cfg->tls_client_cert, &g_tm.cli_cert_buf, &g_tm.cli_cert_len,
                                     pem_err, sizeof(pem_err)) != 0 ||
            opslet_tls_load_pem_file(cfg->tls_client_key, &g_tm.cli_key_buf, &g_tm.cli_key_len,
                                     pem_err, sizeof(pem_err)) != 0) {
            OPSLET_LOGE("tls", "%s", pem_err[0] != '\0' ? pem_err : "failed to load TLS PEM file");
            goto fail;
        }
    }
#if OPSLET_TLS_BUILTIN
    {
        const char *pem_err = opslet_tls_validate_builtin_cert_pem(g_tm.srv_cert_buf, g_tm.srv_cert_len);
        if (pem_err == NULL) {
            pem_err = opslet_tls_validate_builtin_key_pem(g_tm.srv_key_buf, g_tm.srv_key_len);
        }
        if (pem_err == NULL) {
            pem_err = opslet_tls_validate_builtin_cert_pem(g_tm.cli_cert_buf, g_tm.cli_cert_len);
        }
        if (pem_err == NULL) {
            pem_err = opslet_tls_validate_builtin_key_pem(g_tm.cli_key_buf, g_tm.cli_key_len);
        }
        if (pem_err != NULL) {
            OPSLET_LOGE("tls", "%s", pem_err);
            goto fail;
        }
    }
#endif
#endif

    if (cfg->tls_insecure && opslet_config_client_needs_tls(cfg)) {
#if OPSLET_TLS_BUILTIN
        OPSLET_LOGW("tls", "BUILTIN TLS: skipping server CA verification");
#else
        OPSLET_LOGW("tls", "certificate verification disabled by --tls-insecure");
#endif
    }

#if OPSLET_ENABLE_HTTP_SERVER
    if ((cfg->transports & OPSLET_TRANS_HTTP_SRV) != 0u) {
        if (start_adapter(mgr, cfg, &g_http_server_ops,
                          (cfg->transports & OPSLET_TRANS_WS_SRV) != 0u ? "http+ws" : "http") != 0) {
            goto fail;
        }
    }
#endif
#if OPSLET_ENABLE_WS_SERVER
    if ((cfg->transports & OPSLET_TRANS_WS_SRV) != 0u &&
        (cfg->transports & OPSLET_TRANS_HTTP_SRV) == 0u) {
        if (start_adapter(mgr, cfg, &g_ws_server_ops, "ws") != 0) {
            goto fail;
        }
    }
#endif
#if OPSLET_ENABLE_HTTP_CLIENT
    if ((cfg->transports & OPSLET_TRANS_HTTP_CLI) != 0u) {
        if (start_adapter(mgr, cfg, &g_http_client_ops, "http_cli") != 0) {
            goto fail;
        }
    }
#endif
#if OPSLET_ENABLE_WS_CLIENT
    if ((cfg->transports & OPSLET_TRANS_WS_CLI) != 0u) {
        if (start_adapter(mgr, cfg, &g_ws_client_ops, "ws_cli") != 0) {
            goto fail;
        }
    }
#endif
#if OPSLET_ENABLE_MQTT
    if ((cfg->transports & OPSLET_TRANS_MQTT) != 0u) {
        if (start_adapter(mgr, cfg, &g_mqtt_client_ops, "mqtt") != 0) {
            goto fail;
        }
    }
#endif

    if (g_tm.active_count == 0u) {
        char tbuf[64];
        OPSLET_LOGE("agent", "no transport adapter available for transports=%s",
                    opslet_transports_format(cfg->transports, tbuf, sizeof(tbuf)));
        goto fail;
    }

    OPSLET_LOGD("agent", "transport manager initialized active_count=%u",
                (unsigned) g_tm.active_count);
    return 0;

fail:
    transport_mgr_shutdown();
    return -1;
}

void transport_mgr_tick(uint64_t now_ms) {
    size_t i;
    for (i = 0u; i < g_tm.active_count; i++) {
        if (g_tm.active_ops[i] != NULL && g_tm.active_ops[i]->tick != NULL) {
            g_tm.active_ops[i]->tick(now_ms);
        }
    }
}

void transport_mgr_shutdown(void) {
    size_t i;
    for (i = 0u; i < g_tm.active_count; i++) {
        if (g_tm.active_ops[i] != NULL && g_tm.active_ops[i]->shutdown != NULL) {
            g_tm.active_ops[i]->shutdown();
        }
        g_tm.active_ops[i] = NULL;
    }
    g_tm.active_count = 0u;
    memset(g_tm.channels, 0, sizeof(g_tm.channels));
}

void transport_mgr_free_tls(void) {
#if !OPSLET_TLS_NONE
    if (g_tm.srv_key_buf != NULL) {
        opslet_sec_wipe(g_tm.srv_key_buf, g_tm.srv_key_len);
    }
    if (g_tm.cli_key_buf != NULL) {
        opslet_sec_wipe(g_tm.cli_key_buf, g_tm.cli_key_len);
    }
    free(g_tm.srv_ca_buf);
    free(g_tm.srv_cert_buf);
    free(g_tm.srv_key_buf);
    free(g_tm.cli_ca_buf);
    free(g_tm.cli_cert_buf);
    free(g_tm.cli_key_buf);
    g_tm.srv_ca_buf = NULL;
    g_tm.srv_cert_buf = NULL;
    g_tm.srv_key_buf = NULL;
    g_tm.cli_ca_buf = NULL;
    g_tm.cli_cert_buf = NULL;
    g_tm.cli_key_buf = NULL;
    g_tm.srv_ca_len = 0u;
    g_tm.srv_cert_len = 0u;
    g_tm.srv_key_len = 0u;
    g_tm.cli_ca_len = 0u;
    g_tm.cli_cert_len = 0u;
    g_tm.cli_key_len = 0u;
#endif
}

uint64_t transport_mgr_register_channel(transport_channel_t *ch) {
    size_t i;
    if (ch == NULL) {
        return 0u;
    }
    for (i = 0; i < TRANSPORT_MAX_CHANNELS; i++) {
        if (g_tm.channels[i] == NULL) {
            uint64_t id = g_tm.next_ch_id++;
            if (id == 0u) {
                id = g_tm.next_ch_id++;
            }
            ch->id = id;
            g_tm.channels[i] = ch;
            return id;
        }
    }
    return 0u;
}

void transport_mgr_unregister_channel(uint64_t ch_id, bool notify_close) {
    size_t i;
    if (ch_id == 0u) {
        return;
    }
    for (i = 0; i < TRANSPORT_MAX_CHANNELS; i++) {
        if (g_tm.channels[i] != NULL && g_tm.channels[i]->id == ch_id) {
            g_tm.channels[i]->id = 0u;
            g_tm.channels[i] = NULL;
            break;
        }
    }
    if (notify_close) {
#if OPSLET_ENABLE_FILE_XFER
        file_xfer_on_channel_close(ch_id);
#endif
#if OPSLET_ENABLE_EXEC
        exec_mgr_on_channel_close(ch_id);
#endif
    }
}

transport_channel_t *transport_mgr_find_channel(uint64_t ch_id) {
    size_t i;
    if (ch_id == 0u) {
        return NULL;
    }
    for (i = 0; i < TRANSPORT_MAX_CHANNELS; i++) {
        if (g_tm.channels[i] != NULL && g_tm.channels[i]->id == ch_id) {
            return g_tm.channels[i];
        }
    }
    return NULL;
}

int transport_mgr_send_ctrl(uint64_t ch_id, const char *json_str, size_t len) {
    transport_channel_t *ch = transport_mgr_find_channel(ch_id);
    if (ch == NULL || ch->send_ctrl == NULL) {
        return -1;
    }
    return ch->send_ctrl(ch, json_str, len);
}

int transport_mgr_send_frame(uint64_t ch_id, const opslet_frame_hdr_t *hdr, const void *payload) {
    transport_channel_t *ch = transport_mgr_find_channel(ch_id);
    if (ch == NULL || ch->send_frame == NULL) {
        return -1;
    }
    return ch->send_frame(ch, hdr, payload);
}

bool transport_mgr_can_write(uint64_t ch_id) {
    transport_channel_t *ch = transport_mgr_find_channel(ch_id);
    if (ch == NULL) {
        return false;
    }
    if (ch->can_write != NULL) {
        return ch->can_write(ch);
    }
    return true;
}

/* Configure per-connection Mongoose TLS options; enforces CA verification on
 * outbound client links unless --tls-insecure is enabled (or OPSLET_TLS_BACKEND=BUILTIN). */
int transport_tls_init_conn(struct mg_connection *c, const char *url, bool is_server) {
#if OPSLET_TLS_NONE
    (void) c;
    (void) url;
    (void) is_server;
    return -1;
#else
    opslet_tls_conn_cfg_t tcfg;
    char sni[300];
    memset(&tcfg, 0, sizeof(tcfg));
    if (is_server) {
        tcfg.ca_buf = g_tm.srv_ca_buf;
        tcfg.ca_len = g_tm.srv_ca_len;
        tcfg.cert_buf = g_tm.srv_cert_buf;
        tcfg.cert_len = g_tm.srv_cert_len;
        tcfg.key_buf = g_tm.srv_key_buf;
        tcfg.key_len = g_tm.srv_key_len;
        tcfg.is_server = true;
        tcfg.insecure = false;
    } else {
        tcfg.ca_buf = g_tm.cli_ca_buf;
        tcfg.ca_len = g_tm.cli_ca_len;
        tcfg.cert_buf = g_tm.cli_cert_buf;
        tcfg.cert_len = g_tm.cli_cert_len;
        tcfg.key_buf = g_tm.cli_key_buf;
        tcfg.key_len = g_tm.cli_key_len;
        tcfg.is_server = false;
        tcfg.insecure = (g_tm.cfg != NULL && g_tm.cfg->tls_insecure);
    }

    if (opslet_tls_init_conn(c, url, &tcfg, sni, sizeof(sni)) != 0) {
        OPSLET_LOGE("tls", "connection initialization failed role=%s",
                    is_server ? "server" : "client");
        return -1;
    }
    OPSLET_LOGD("tls", "connection initialized role=%s sni=%s",
                is_server ? "server" : "client", sni[0] != '\0' ? sni : "-");
    return 0;
#endif
}
