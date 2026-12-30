/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_MQTT_WS_H
#define OPSLET_MQTT_WS_H

#include "opslet/mg.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns true if url uses an MQTT-over-WebSocket scheme ("ws://" or "wss://"). */
bool opslet_mqtt_url_is_ws(const char *url);

/* Connect to an MQTT 3.1.1 broker over TCP/TLS or WebSocket.
 * - For non-WS URLs, delegates to mg_mqtt_connect() and queues CONNECT immediately.
 * - For ws:// / wss:// URLs, opens a WebSocket with "Sec-WebSocket-Protocol: mqtt"
 *   (preserving Host from orig_url when connect_url was DNS-rewritten); the caller
 *   must send CONNECT via opslet_mqtt_login() upon MG_EV_WS_OPEN, feed incoming
 *   MG_EV_WS_MSG frames to opslet_mqtt_ws_process_msg(), and validate MG_EV_WS_CTL
 *   frames via opslet_mqtt_ws_process_ctl(). */
struct mg_connection *opslet_mqtt_connect(struct mg_mgr *mgr,
                                          const char *connect_url,
                                          const char *orig_url,
                                          const struct mg_mqtt_opts *opts,
                                          mg_event_handler_t fn,
                                          void *fn_data);

/* Send MQTT 3.1.1 control packets, transparently wrapping in a WebSocket binary
 * frame when c->is_websocket is set. Returns 0 on success, -1 on error (marks
 * c->is_closing on partial/OOM write). */
int opslet_mqtt_login(struct mg_connection *c, const struct mg_mqtt_opts *opts);
int opslet_mqtt_pub(struct mg_connection *c, const struct mg_mqtt_opts *opts,
                    uint16_t *out_pid);
int opslet_mqtt_sub(struct mg_connection *c, const struct mg_mqtt_opts *opts,
                    uint16_t *out_pid);
int opslet_mqtt_ping(struct mg_connection *c);
int opslet_mqtt_disconnect(struct mg_connection *c);

/* Feed an incoming WebSocket message from an MQTT-over-WebSocket connection into
 * the reassembly buffer, parse complete MQTT 3.1.1 packets, send QoS ACKs over
 * WebSocket binary frames, and dispatch MG_EV_MQTT_OPEN / MG_EV_MQTT_MSG /
 * MG_EV_MQTT_CMD to c's event handler. */
void opslet_mqtt_ws_process_msg(struct mg_connection *c, struct mg_iobuf *rx,
                                const struct mg_ws_message *wm);

/* Validate incoming WebSocket control/continuation frames on an MQTT-over-WebSocket
 * connection (rejects orphan continuation frames and fragmented/oversized control
 * frames without touching c->recv). */
void opslet_mqtt_ws_process_ctl(struct mg_connection *c,
                                const struct mg_ws_message *wm);

/* Release any buffered MQTT-over-WebSocket receive bytes. */
void opslet_mqtt_ws_rx_reset(struct mg_iobuf *rx);

#ifdef __cplusplus
}
#endif

#endif /* OPSLET_MQTT_WS_H */
