/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_AGENT_TRANSPORT_MGR_H
#define OPSLET_AGENT_TRANSPORT_MGR_H

#include "config.h"
#include "opslet/config_defs.h"
#include "opslet/sec.h"
#include "transport/transport.h"

#include "opslet/mg.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Pre-loaded and validated dual-role TLS PEM buffers. Owned by caller so
 * rollback snapshots outlive mg_mgr_free() cleanly across in-process reloads. */
typedef struct {
#if !OPSLET_TLS_NONE
    char  *srv_ca_buf;
    size_t srv_ca_len;
    char  *srv_cert_buf;
    size_t srv_cert_len;
    char  *srv_key_buf;
    size_t srv_key_len;
    char  *cli_ca_buf;
    size_t cli_ca_len;
    char  *cli_cert_buf;
    size_t cli_cert_len;
    char  *cli_key_buf;
    size_t cli_key_len;
#else
    int    unused;
#endif
} transport_tls_bundle_t;

/* Load and dry-run validate all TLS PEM files referenced by cfg.
 * Returns 0 on success, -1 on error (wiping/freeing any partial allocations). */
int  transport_tls_bundle_load(const opslet_config_t *cfg, transport_tls_bundle_t *out,
                               char *err_buf, size_t err_cap);
void transport_tls_bundle_free(transport_tls_bundle_t *bundle);

/* Initialize transport adapters with a caller-owned pre-loaded TLS bundle.
 * The bundle MUST remain alive until after mg_mgr_free(mgr). */
int  transport_mgr_init(struct mg_mgr *mgr, const opslet_config_t *cfg,
                        const transport_tls_bundle_t *tls_bundle);
void transport_mgr_tick(uint64_t now_ms);
void transport_mgr_stop_ingress(void);
void transport_mgr_shutdown(void);

/* Reload drain helpers */
void transport_mgr_mark_close_after_reply(uint64_t ch_id);
void transport_mgr_begin_drain(uint64_t reload_ch_id);
bool transport_mgr_is_drained(bool *out_has_rev_http);

/* Channel lifecycle registration (called by transport adapters on main thread) */
uint64_t             transport_mgr_register_channel(transport_channel_t *ch);
void                 transport_mgr_unregister_channel(uint64_t ch_id, bool notify_close);
transport_channel_t *transport_mgr_find_channel(uint64_t ch_id);

/* Safe channel-ID-addressed send helpers (no-op returning -1 if channel closed) */
int  transport_mgr_send_ctrl(uint64_t ch_id, const char *json_str, size_t len);
int  transport_mgr_send_frame(uint64_t ch_id, const opslet_frame_hdr_t *hdr, const void *payload);
bool transport_mgr_can_write(uint64_t ch_id);

/* TLS initialization helper (uses pre-loaded PEM buffers from config) */
int  transport_tls_init_conn(struct mg_connection *c, const char *url, bool is_server);

/* External adapter vtables (conditionally compiled) */
#if OPSLET_ENABLE_HTTP_SERVER
extern const transport_ops_t g_http_server_ops;
void http_server_build_cors_hdrs(char *buf, size_t cap, bool is_preflight);
void http_server_reply_json_signed(struct mg_connection *c, int http_status,
                                   const opslet_sec_http_req_ctx_t *req_ctx,
                                   bool include_server_ts,
                                   const char *json, size_t len,
                                   bool close_conn);
void http_server_mark_close_after_reply(transport_channel_t *ch);
#endif
#if OPSLET_ENABLE_WS_SERVER
extern const transport_ops_t g_ws_server_ops;
void ws_server_handle_upgrade(struct mg_connection *c, struct mg_http_message *hm);
void ws_server_handle_event(struct mg_connection *c, int ev, void *ev_data);
void ws_server_tick_slots(uint64_t now_ms);
void ws_server_cleanup_slots(void);
void ws_server_begin_drain_slots(void);
bool ws_server_is_drained_slots(void);
void ws_server_stop_ingress_slots(void);
#endif
#if OPSLET_ENABLE_HTTP_CLIENT
extern const transport_ops_t g_http_client_ops;
#endif
#if OPSLET_ENABLE_WS_CLIENT
extern const transport_ops_t g_ws_client_ops;
#endif
#if OPSLET_ENABLE_MQTT
extern const transport_ops_t g_mqtt_client_ops;
#endif

#endif /* OPSLET_AGENT_TRANSPORT_MGR_H */
