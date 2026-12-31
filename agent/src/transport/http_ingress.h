/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_AGENT_HTTP_INGRESS_H
#define OPSLET_AGENT_HTTP_INGRESS_H

#include "opslet/mg.h"

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    HTTP_INGRESS_PASS = 0,
    HTTP_INGRESS_REPEAT_HDRS = 1,
    HTTP_INGRESS_HANDLED = 2,
} http_ingress_action_t;

typedef struct {
    bool     hdr_done;
    bool     has_cl;
    bool     has_te;
    bool     is_chunked;
    uint64_t expected_cl;
} http_ingress_req_t;

typedef struct {
    bool     ws_only;
    bool     draining;
    bool     allow_file_put;
    bool     allow_cors;
    uint64_t max_body_size;
} http_ingress_policy_t;

/* Mark connection draining and detach HTTP parser without freeing recv.buf so
 * any active Mongoose http_cb() frame on the call stack exits cleanly. */
void http_ingress_drain_and_detach(struct mg_connection *c);

/* Send an HTTP reply with Connection: close and immediately drain+detach. */
void http_ingress_reply_close(struct mg_connection *c, int status,
                              const char *extra_hdrs, const char *body);

/* Guard MG_EV_HTTP_HDRS / MG_EV_HTTP_MSG against post-upgrade, draining, or
 * closing connections (including Mongoose MG_EV_CLOSE truncated-body events). */
bool http_ingress_allow_http_event(struct mg_connection *c);

/* Unified header-stage validation gate for http:// and ws:// listeners.
 *
 * Enforces a strict three-layer validation order:
 *   L1 (Service State): draining -> 503, repeat MG_EV_HTTP_HDRS -> REPEAT_HDRS.
 *   L2 (Protocol Syntax & Anti-Smuggling): response-line method / invalid proto
 *       / duplicate or conflicting CL+TE / bad TE -> 400, header overflow -> 431,
 *       POST/PUT without CL or TE -> 411.
 *   L3 (Route & Transport Policy): WS-only non-/v1/ws -> early 426 Upgrade
 *       Required (client auto-fallback contract, zero body buffering); /v1/ws
 *       forbids body/TE and non-HTTP/1.1 -> 400; HTTP enforces max_body_size
 *       -> 413 (except file PUT segments) and rejects CORS OPTIONS body -> 400. */
http_ingress_action_t http_ingress_on_hdrs(struct mg_connection *c,
                                           const struct mg_http_message *hm,
                                           const http_ingress_policy_t *policy,
                                           http_ingress_req_t *req,
                                           bool *out_is_file_put);

/* Unified message-stage body completeness and policy gate (paired with
 * http_ingress_on_hdrs: L1 draining -> 503, L2 hdr_done/body framing integrity
 * -> 400, L3 ws_only zero-body / HTTP max_body_size -> 400 / 413). */
http_ingress_action_t http_ingress_on_msg(struct mg_connection *c,
                                          const struct mg_http_message *hm,
                                          const http_ingress_policy_t *policy,
                                          http_ingress_req_t *req);

#endif /* OPSLET_AGENT_HTTP_INGRESS_H */
