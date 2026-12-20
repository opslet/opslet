/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_AGENT_TRANSPORT_MGR_H
#define OPSLET_AGENT_TRANSPORT_MGR_H

#include "config.h"
#include "opslet/config_defs.h"
#include "opslet/sec.h"
#include "transport/transport.h"

#include "mongoose.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Caller must invoke transport_mgr_free_tls() AFTER mg_mgr_free(mgr),
 * both on normal shutdown and when transport_mgr_init() fails. */
int  transport_mgr_init(struct mg_mgr *mgr, const opslet_config_t *cfg);
void transport_mgr_tick(uint64_t now_ms);
void transport_mgr_shutdown(void);
void transport_mgr_free_tls(void);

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
#endif
#if OPSLET_ENABLE_WS_SERVER
extern const transport_ops_t g_ws_server_ops;
void ws_server_handle_upgrade(struct mg_connection *c, struct mg_http_message *hm);
void ws_server_handle_event(struct mg_connection *c, int ev, void *ev_data);
void ws_server_tick_slots(uint64_t now_ms);
void ws_server_cleanup_slots(void);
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
