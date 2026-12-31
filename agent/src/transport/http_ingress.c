/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "transport/http_ingress.h"

#include "dispatcher.h"
#include "opslet/config_defs.h"
#include "opslet/fmt.h"
#include "opslet/log.h"

#if OPSLET_ENABLE_FILE_XFER && OPSLET_ENABLE_HTTP_SERVER
#include "file/file_http.h"
#endif

#include <string.h>

void http_ingress_drain_and_detach(struct mg_connection *c) {
    if (c == NULL) {
        return;
    }
    c->is_draining = 1;
    if (!c->is_websocket) {
        c->pfn = NULL;
        c->pfn_data = NULL;
        c->recv.len = 0u;
    }
}

void http_ingress_reply_close(struct mg_connection *c, int status,
                              const char *extra_hdrs, const char *body) {
    const char *payload = (body != NULL) ? body : "";
    if (c == NULL) {
        return;
    }
    if (extra_hdrs != NULL && extra_hdrs[0] != '\0') {
        char hdrs[1536];
        opslet_snprintf(hdrs, sizeof(hdrs), "%sConnection: close\r\n", extra_hdrs);
        mg_http_reply(c, status, hdrs, "%s", payload);
    } else {
        mg_http_reply(c, status, "Connection: close\r\n", "%s", payload);
    }
    http_ingress_drain_and_detach(c);
}

bool http_ingress_allow_http_event(struct mg_connection *c) {
    if (c == NULL) {
        return false;
    }
    if (c->is_websocket) {
        return false;
    }
    if (c->is_draining || c->is_closing) {
        c->pfn = NULL;
        c->recv.len = 0u;
        return false;
    }
    return true;
}

http_ingress_action_t http_ingress_on_hdrs(struct mg_connection *c,
                                           const struct mg_http_message *hm,
                                           const http_ingress_policy_t *policy,
                                           http_ingress_req_t *req,
                                           bool *out_is_file_put) {
    int hdr_rc;
    bool is_file_put = false;
    bool is_ws_uri;
    bool has_body;
    bool is_post_or_put;

    if (out_is_file_put != NULL) {
        *out_is_file_put = false;
    }

    if (!http_ingress_allow_http_event(c)) {
        return HTTP_INGRESS_HANDLED;
    }
    if (hm == NULL || policy == NULL || req == NULL) {
        http_ingress_reply_close(c, 400, NULL, "Bad Request\n");
        return HTTP_INGRESS_HANDLED;
    }

    /* =========================================================================
     * L1: Service & Connection State Gate (503 / repeat-header idempotency)
     * ========================================================================= */
    if (policy->draining) {
        char msg[256];
        opslet_snprintf(msg, sizeof(msg), "%s\n", dispatcher_draining_reason());
        http_ingress_reply_close(c, 503, NULL, msg);
        return HTTP_INGRESS_HANDLED;
    }

    if (req->hdr_done) {
        return HTTP_INGRESS_REPEAT_HDRS;
    }

    memset(req, 0, sizeof(*req));
    req->hdr_done = true;

    /* =========================================================================
     * L2: HTTP Protocol Syntax & Anti-Smuggling Framing (400 / 431 / 411)
     *     Must run before any route-specific policy so malformed or smuggled
     *     requests never receive route-level status codes (e.g. 426 / 413).
     * ========================================================================= */
    if (hm->method.buf != NULL && hm->method.len >= 5u &&
        mg_strcasecmp(mg_str_n(hm->method.buf, 5u), mg_str("HTTP/")) == 0) {
        http_ingress_reply_close(c, 400, NULL, "Bad Request\n");
        return HTTP_INGRESS_HANDLED;
    }

    if (mg_strcasecmp(hm->proto, mg_str("HTTP/1.1")) != 0 &&
        mg_strcasecmp(hm->proto, mg_str("HTTP/1.0")) != 0) {
        http_ingress_reply_close(c, 400, NULL, "Bad Request\n");
        return HTTP_INGRESS_HANDLED;
    }

    hdr_rc = dispatcher_validate_http_headers(hm, &req->has_cl, &req->expected_cl,
                                              &req->has_te, &req->is_chunked);
    if (hdr_rc != 0) {
        http_ingress_reply_close(c, hdr_rc, NULL,
                                 hdr_rc == 431 ? "Request Header Fields Too Large\n"
                                               : "Bad Request\n");
        return HTTP_INGRESS_HANDLED;
    }

    is_post_or_put = (mg_strcasecmp(hm->method, mg_str("POST")) == 0 ||
                      mg_strcasecmp(hm->method, mg_str("PUT")) == 0);
    if (!req->has_cl && !req->has_te && is_post_or_put) {
        http_ingress_reply_close(c, 411, NULL, "Length Required\n");
        return HTTP_INGRESS_HANDLED;
    }

    /* =========================================================================
     * L3: Route & Transport Policy (426 / 413 / 400)
     * ========================================================================= */
#if OPSLET_ENABLE_FILE_XFER && OPSLET_ENABLE_HTTP_SERVER
    if (policy->allow_file_put &&
        mg_strcasecmp(hm->method, mg_str("PUT")) == 0 &&
        file_http_is_upload_seg_uri(hm->uri, NULL, 0u)) {
        is_file_put = true;
    }
#endif
    if (out_is_file_put != NULL) {
        *out_is_file_put = is_file_put;
    }

    is_ws_uri = (mg_strcmp(hm->uri, mg_str("/v1/ws")) == 0);
    has_body = req->is_chunked || (req->has_cl && req->expected_cl > 0u);

    if (policy->ws_only) {
        /* Protocol contract: a WS-only listener (--listen ws(s)://...) MUST
         * reject syntactically valid non-/v1/ws HTTP requests (including
         * POST /v1/rpc and POST /v1/file/upload/init with JSON bodies or
         * chunked TE) with 426 Upgrade Required + Upgrade: websocket so that
         * opsctl and other auto-mode clients detect WS-only mode and fall back
         * to /v1/ws. Replying and detaching here at MG_EV_HTTP_HDRS guarantees
         * zero request-body buffering. Do NOT replace this with 400. */
        if (!is_ws_uri) {
            http_ingress_reply_close(c, 426, "Upgrade: websocket\r\n",
                                     "Upgrade Required\n");
            return HTTP_INGRESS_HANDLED;
        }
        /* /v1/ws upgrade requests must never carry a body or TE (anti-smuggling). */
        if (has_body) {
            http_ingress_reply_close(c, 400, NULL, "Bad Request\n");
            return HTTP_INGRESS_HANDLED;
        }
    } else {
        if (!is_file_put && req->has_cl && req->expected_cl > policy->max_body_size) {
            OPSLET_LOGD("http-srv", "request body too large conn=%llu status=413",
                        (unsigned long long) c->id);
            http_ingress_reply_close(c, 413, NULL, "Payload Too Large\n");
            return HTTP_INGRESS_HANDLED;
        }
        if (has_body &&
            (is_ws_uri ||
             (policy->allow_cors && mg_strcasecmp(hm->method, mg_str("OPTIONS")) == 0))) {
            http_ingress_reply_close(c, 400, NULL, "Bad Request\n");
            return HTTP_INGRESS_HANDLED;
        }
    }

    /* WebSocket upgrades require HTTP/1.1 in both ws_only and http modes. */
    if (is_ws_uri && mg_strcasecmp(hm->proto, mg_str("HTTP/1.1")) != 0) {
        http_ingress_reply_close(c, 400, NULL, "Bad Request\n");
        return HTTP_INGRESS_HANDLED;
    }

    return HTTP_INGRESS_PASS;
}

http_ingress_action_t http_ingress_on_msg(struct mg_connection *c,
                                          const struct mg_http_message *hm,
                                          const http_ingress_policy_t *policy,
                                          http_ingress_req_t *req) {
    http_ingress_req_t cur;

    if (!http_ingress_allow_http_event(c)) {
        return HTTP_INGRESS_HANDLED;
    }
    if (policy == NULL || req == NULL) {
        http_ingress_reply_close(c, 400, NULL, "Bad Request\n");
        return HTTP_INGRESS_HANDLED;
    }

    cur = *req;
    memset(req, 0, sizeof(*req));

    /* L1: Service State (503) */
    if (policy->draining) {
        char msg[256];
        opslet_snprintf(msg, sizeof(msg), "%s\n", dispatcher_draining_reason());
        http_ingress_reply_close(c, 503, NULL, msg);
        return HTTP_INGRESS_HANDLED;
    }

    /* L2: Framing Completeness (400 on missing hdr_done or truncated/unexpected body) */
    if (!cur.hdr_done || hm == NULL) {
        http_ingress_reply_close(c, 400, NULL, "Bad Request\n");
        return HTTP_INGRESS_HANDLED;
    }
    if (cur.has_cl && hm->body.len != cur.expected_cl) {
        http_ingress_reply_close(c, 400, NULL, "Bad Request\n");
        return HTTP_INGRESS_HANDLED;
    }
    if (!cur.has_cl && !cur.has_te && hm->body.len != 0u) {
        http_ingress_reply_close(c, 400, NULL, "Bad Request\n");
        return HTTP_INGRESS_HANDLED;
    }

    /* L3: Transport Policy (ws_only zero-body -> 400; HTTP max_body_size -> 413) */
    if (policy->ws_only && hm->body.len != 0u) {
        http_ingress_reply_close(c, 400, NULL, "Bad Request\n");
        return HTTP_INGRESS_HANDLED;
    }
    if (!policy->ws_only && hm->body.len > policy->max_body_size) {
        OPSLET_LOGD("http-srv", "request body too large conn=%llu status=413",
                    (unsigned long long) c->id);
        http_ingress_reply_close(c, 413, NULL, "Payload Too Large\n");
        return HTTP_INGRESS_HANDLED;
    }

    return HTTP_INGRESS_PASS;
}
