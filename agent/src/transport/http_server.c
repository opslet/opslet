/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "dispatcher.h"
#include "opslet/fmt.h"
#include "opslet/config_defs.h"
#include "opslet/log.h"
#include "opslet/pal.h"
#include "opslet/protocol.h"
#include "opslet/sec.h"
#include "opslet/util.h"
#include "transport/transport_mgr.h"

#if OPSLET_ENABLE_EXEC
#include "exec/exec_mgr.h"
#endif
#if OPSLET_ENABLE_FILE_XFER
#include "file/file_http.h"
#endif

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#define HTTP_SRV_MAX_CONNS        128u
#define HTTP_SRV_MAX_HDR_BUF      65536u
#define HTTP_SRV_HDR_TIMEOUT_MS   10000ULL
#define HTTP_SRV_BODY_TIMEOUT_MS  30000ULL
#define HTTP_SRV_IDLE_TIMEOUT_MS  60000ULL
#define HTTP_SRV_DRAIN_TIMEOUT_MS 15000ULL
#define HTTP_SRV_MAX_BODY_SIZE    (1024ULL * 1024ULL)

typedef struct {
    struct mg_connection     *conn;
    transport_channel_t       rpc_ch;
    bool                      rpc_close_after_reply;
    bool                      has_rpc_req_ctx;
    opslet_sec_http_req_ctx_t rpc_req_ctx;
    uint64_t                  created_ms;
    uint64_t                  last_active_ms;
    uint64_t                  hdr_start_ms;
    uint64_t                  body_start_ms;
    bool                      got_hdrs;
    bool                      hdr_done;
    bool                      preauth_ok;
#if OPSLET_ENABLE_FILE_XFER
    file_http_conn_t         *file_ctx;
#endif
} http_conn_state_t;

typedef struct {
    struct mg_mgr         *mgr;
    struct mg_connection  *listener;
    const opslet_config_t *cfg;
    uint32_t               active_conns;
    bool                   draining;
    bool                   shutting_down;
} http_server_state_t;

static http_server_state_t g_hs;

static http_conn_state_t *get_conn_state(struct mg_connection *c) {
    http_conn_state_t *st = NULL;
    memcpy(&st, c->data, sizeof(st));
    return st;
}

static void set_conn_state(struct mg_connection *c, http_conn_state_t *st) {
    memcpy(c->data, &st, sizeof(st));
}

void http_server_build_cors_hdrs(char *buf, size_t cap, bool is_preflight) {
#if OPSLET_ENABLE_CORS
    const opslet_config_t *cfg = (g_hs.cfg != NULL) ? g_hs.cfg : dispatcher_config();
    if (cfg == NULL || cfg->cors_origin[0] == '\0') {
        if (cap > 0u) {
            buf[0] = '\0';
        }
        return;
    }
    if (is_preflight) {
        opslet_snprintf(buf, cap,
                 "Access-Control-Allow-Origin: %s\r\n"
                 "Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS\r\n"
                 "Access-Control-Allow-Headers: Authorization, Content-Type, Range, X-Opslet-Ts, X-Opslet-Nonce, X-Opslet-Content-Sha256\r\n"
                 "Access-Control-Expose-Headers: Content-Range, X-File-Mtime, X-Opslet-Ts, X-Opslet-Nonce, X-Opslet-Content-Sha256, X-Opslet-Sig, X-Opslet-Server-Ts\r\n",
                 cfg->cors_origin);
    } else {
        opslet_snprintf(buf, cap,
                 "Access-Control-Allow-Origin: %s\r\n"
                 "Access-Control-Expose-Headers: Content-Range, X-File-Mtime, X-Opslet-Ts, X-Opslet-Nonce, X-Opslet-Content-Sha256, X-Opslet-Sig, X-Opslet-Server-Ts\r\n",
                 cfg->cors_origin);
    }
#else
    (void) is_preflight;
    if (cap > 0u) {
        buf[0] = '\0';
    }
#endif
}

static const char *http_status_reason(int code) {
    switch (code) {
        case 200: return "OK";
        case 204: return "No Content";
        case 206: return "Partial Content";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 409: return "Conflict";
        case 411: return "Length Required";
        case 413: return "Payload Too Large";
        case 416: return "Range Not Satisfiable";
        case 422: return "Unprocessable Entity";
        case 426: return "Upgrade Required";
        case 429: return "Too Many Requests";
        case 431: return "Request Header Fields Too Large";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 503: return "Service Unavailable";
        default:  return "Status";
    }
}

void http_server_reply_json_signed(struct mg_connection *c, int http_status,
                                   const opslet_sec_http_req_ctx_t *req_ctx,
                                   bool include_server_ts,
                                   const char *json, size_t len,
                                   bool close_conn) {
    char cors[512];
    char sig_hdrs[512];
    char hdrs[1200];
    http_server_build_cors_hdrs(cors, sizeof(cors), false);
    sig_hdrs[0] = '\0';
    if (req_ctx != NULL && req_ctx->encrypted) {
        const opslet_config_t *cfg = (g_hs.cfg != NULL) ? g_hs.cfg : dispatcher_config();
        char resp_nonce[33];
        char ct_sha[65];
        uint8_t stack_ct[2048];
        uint8_t *ct_buf = NULL;

        if (cfg == NULL || opslet_sec_gen_nonce_hex(resp_nonce) != 0) {
            mg_http_reply(c, 500, "Connection: close\r\n", "internal error\n");
            c->is_draining = 1;
            return;
        }
        if (len > 0u) {
            uint8_t key[OPSLET_SEC_KEY_SIZE];
            uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE];
            opslet_chacha20_ctx_t chacha;

            if (opslet_sec_http_derive_resp_key(
                    cfg->token, strlen(cfg->token),
                    req_ctx->node_id, strlen(req_ctx->node_id),
                    req_ctx->req_nonce, resp_nonce, key, nonce) != 0) {
                mg_http_reply(c, 500, "Connection: close\r\n", "internal error\n");
                c->is_draining = 1;
                return;
            }
            if (len <= sizeof(stack_ct)) {
                ct_buf = stack_ct;
            } else {
                ct_buf = (uint8_t *) malloc(len);
                if (ct_buf == NULL) {
                    opslet_sec_wipe(key, sizeof(key));
                    opslet_sec_wipe(nonce, sizeof(nonce));
                    mg_http_reply(c, 500, "Connection: close\r\n", "internal error\n");
                    c->is_draining = 1;
                    return;
                }
            }
            opslet_chacha20_init(&chacha, key, nonce, 0u);
            opslet_sec_wipe(key, sizeof(key));
            opslet_sec_wipe(nonce, sizeof(nonce));
            if (opslet_chacha20_update(&chacha, (const uint8_t *) json, ct_buf, len) != 0) {
                opslet_chacha20_wipe(&chacha);
                if (ct_buf != stack_ct) free(ct_buf);
                mg_http_reply(c, 500, "Connection: close\r\n", "internal error\n");
                c->is_draining = 1;
                return;
            }
            opslet_chacha20_wipe(&chacha);
            opslet_sec_sha256_hex(ct_buf, len, ct_sha);
        }
        if (dispatcher_sign_http_resp_ex(http_status, req_ctx, NULL, 0u,
                                         len > 0u ? ct_sha : OPSLET_SEC_EMPTY_SHA256_HEX,
                                         include_server_ts, resp_nonce, NULL,
                                         sig_hdrs, sizeof(sig_hdrs)) <= 0) {
            if (ct_buf != NULL && ct_buf != stack_ct) free(ct_buf);
            mg_http_reply(c, 500, "Connection: close\r\n", "internal error\n");
            c->is_draining = 1;
            return;
        }
        mg_printf(c,
                  "HTTP/1.1 %d %s\r\n"
                  "%s%s"
                  "Content-Type: %s\r\n"
                  "Content-Length: %lu\r\n"
                  "%s\r\n",
                  http_status, http_status_reason(http_status),
                  cors, sig_hdrs,
                  len > 0u ? "application/octet-stream" : "application/json",
                  (unsigned long) len,
                  close_conn ? "Connection: close\r\n" : "");
        if (len > 0u && ct_buf != NULL) {
            (void) mg_send(c, ct_buf, len);
        }
        if (ct_buf != NULL && ct_buf != stack_ct) {
            free(ct_buf);
        }
        c->pfn_data = NULL;
        if (close_conn) {
            c->is_draining = 1;
        }
        return;
    }
    if (req_ctx != NULL) {
        if (dispatcher_sign_http_resp(http_status, req_ctx, json, len, NULL,
                                      include_server_ts, sig_hdrs, sizeof(sig_hdrs)) <= 0) {
            mg_http_reply(c, 500, "Connection: close\r\n", "internal error\n");
            c->is_draining = 1;
            return;
        }
    }
    opslet_snprintf(hdrs, sizeof(hdrs),
             "%s%sContent-Type: application/json\r\n%s",
             cors, sig_hdrs, close_conn ? "Connection: close\r\n" : "");
    mg_http_reply(c, http_status, hdrs, "%.*s", (int) len, json);
    if (close_conn) {
        c->is_draining = 1;
    }
}

static bool http_srv_decrypt_req_body(const opslet_sec_http_req_ctx_t *req_ctx,
                                      struct mg_str body,
                                      char **out_alloc,
                                      const char **out_ptr,
                                      size_t *out_len) {
    *out_alloc = NULL;
    *out_ptr = body.buf;
    *out_len = body.len;
    if (req_ctx == NULL || !req_ctx->encrypted || body.len == 0u) {
        return true;
    }
    {
        const opslet_config_t *cfg = (g_hs.cfg != NULL) ? g_hs.cfg : dispatcher_config();
        uint8_t key[OPSLET_SEC_KEY_SIZE];
        uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE];
        opslet_chacha20_ctx_t chacha;
        char *pt;

        if (cfg == NULL ||
            opslet_sec_http_derive_req_key(
                cfg->token, strlen(cfg->token),
                req_ctx->node_id, strlen(req_ctx->node_id),
                req_ctx->req_nonce, key, nonce) != 0) {
            return false;
        }
        pt = (char *) malloc(body.len + 1u);
        if (pt == NULL) {
            opslet_sec_wipe(key, sizeof(key));
            opslet_sec_wipe(nonce, sizeof(nonce));
            return false;
        }
        opslet_chacha20_init(&chacha, key, nonce, 0u);
        opslet_sec_wipe(key, sizeof(key));
        opslet_sec_wipe(nonce, sizeof(nonce));
        if (opslet_chacha20_update(&chacha, (const uint8_t *) body.buf,
                                   (uint8_t *) pt, body.len) != 0) {
            opslet_chacha20_wipe(&chacha);
            free(pt);
            return false;
        }
        opslet_chacha20_wipe(&chacha);
        pt[body.len] = '\0';
        *out_alloc = pt;
        *out_ptr = pt;
        *out_len = body.len;
        return true;
    }
}

static void reply_json_signed(struct mg_connection *c, int http_status,
                              const opslet_sec_http_req_ctx_t *req_ctx,
                              bool include_server_ts,
                              const char *json, size_t len) {
    http_server_reply_json_signed(c, http_status, req_ctx, include_server_ts, json, len, false);
}

void http_server_mark_close_after_reply(transport_channel_t *ch) {
    if (ch != NULL && ch->kind == TRANSPORT_CH_HTTP_SRV && ch->impl != NULL) {
        http_conn_state_t *st = (http_conn_state_t *) ch->impl;
        st->rpc_close_after_reply = true;
    }
}

/* Channel send_ctrl callback for POST /v1/rpc. Replies with a signed 200 JSON
 * response and unregisters the ephemeral RPC channel (allowing deferred replies
 * such as sync exec.run to complete outside handle_http_msg). */
static int http_rpc_send_ctrl(transport_channel_t *ch, const char *json_str, size_t len) {
    http_conn_state_t *st = (http_conn_state_t *) ch->impl;
    uint64_t id = ch->id;
    bool close_conn;

    if (st == NULL || st->conn == NULL || st->conn->is_closing || st->conn->is_draining) {
        transport_mgr_unregister_channel(id, false);
        return -1;
    }

    close_conn = st->rpc_close_after_reply;
    http_server_reply_json_signed(st->conn, 200,
                                  st->has_rpc_req_ctx ? &st->rpc_req_ctx : NULL,
                                  false, json_str, len, close_conn);
    st->has_rpc_req_ctx = false;
    if (close_conn) {
        st->conn->is_draining = 1;
        st->rpc_close_after_reply = false;
    }
    transport_mgr_unregister_channel(id, false);
    return 0;
}

static int http_rpc_send_frame(transport_channel_t *ch, const opslet_frame_hdr_t *hdr,
                               const void *payload) {
    (void) ch;
    (void) hdr;
    (void) payload;
    return -1;
}

static bool parse_upload_commit_uri(struct mg_str uri, char *upload_id_out, size_t cap) {
    const char *prefix = "/v1/file/upload/";
    const char *suffix = "/commit";
    size_t plen = strlen(prefix);
    size_t slen = strlen(suffix);
    size_t mid;
    size_t i;

    if (uri.len <= plen + slen) {
        return false;
    }
    if (memcmp(uri.buf, prefix, plen) != 0 ||
        memcmp(uri.buf + uri.len - slen, suffix, slen) != 0) {
        return false;
    }
    mid = uri.len - plen - slen;
    if (mid == 0u || mid > 32u || mid >= cap || memchr(uri.buf + plen, '/', mid) != NULL) {
        return false;
    }
    for (i = 0u; i < mid; i++) {
        unsigned char ch = (unsigned char) uri.buf[plen + i];
        if (!isalnum(ch) && ch != '-' && ch != '_') {
            return false;
        }
    }
    memcpy(upload_id_out, uri.buf + plen, mid);
    upload_id_out[mid] = '\0';
    return true;
}

static bool parse_task_log_uri(struct mg_str uri, char *task_id_out, size_t cap) {
    const char *prefix = "/v1/tasks/";
    const char *suffix = "/log";
    size_t plen = strlen(prefix);
    size_t slen = strlen(suffix);
    size_t mid;

    if (uri.len <= plen + slen) {
        return false;
    }
    if (memcmp(uri.buf, prefix, plen) != 0) {
        return false;
    }
    if (memcmp(uri.buf + uri.len - slen, suffix, slen) != 0) {
        return false;
    }
    mid = uri.len - plen - slen;
    if (mid == 0u || mid >= cap || memchr(uri.buf + plen, '/', mid) != NULL) {
        return false;
    }
    memcpy(task_id_out, uri.buf + plen, mid);
    task_id_out[mid] = '\0';
    return true;
}

#if OPSLET_ENABLE_EXEC
static uint64_t parse_query_u64(const struct mg_str *query, const char *name, uint64_t def_val) {
    char buf[32];
    size_t blen = 0u;
    uint64_t v = 0u;
    if (dispatcher_get_query_var(query, name, buf, sizeof(buf), &blen) != 0 ||
        blen == 0u || !opslet_parse_u64_cstr(buf, &v)) {
        return def_val;
    }
    return v;
}
#endif

static void reply_http_auth_error(struct mg_connection *c,
                                  const struct mg_http_message *hm,
                                  opslet_sec_http_rc_t auth_rc,
                                  const opslet_sec_http_req_ctx_t *req_ctx,
                                  bool close_conn) {
    const char *emsg = (auth_rc == OPSLET_SEC_HTTP_ERR_SKEW) ? "clock skew" :
                       (auth_rc == OPSLET_SEC_HTTP_ERR_REPLAY) ? "replayed nonce" :
                       (auth_rc == OPSLET_SEC_HTTP_ERR_BODY_HASH) ? "content sha256 mismatch" :
                                                                    "unauthorized";
    const char *log_reason = (auth_rc == OPSLET_SEC_HTTP_ERR_MODE) ? "encryption mode mismatch" : emsg;
    bool sign_401 = (auth_rc == OPSLET_SEC_HTTP_ERR_SKEW ||
                     auth_rc == OPSLET_SEC_HTTP_ERR_REPLAY ||
                     auth_rc == OPSLET_SEC_HTTP_ERR_BODY_HASH);
    bool include_ts = (auth_rc == OPSLET_SEC_HTTP_ERR_SKEW);
    size_t elen = 0u;
    char *err;

    OPSLET_LOGW("http-srv", "auth rejected conn=%llu path=%.*s status=401 reason=%s",
                (unsigned long long) c->id,
                hm->uri.len > 128u ? 128 : (int) hm->uri.len, hm->uri.buf, log_reason);
    err = opslet_envelope_build_resp_err("-", "sys.auth", (int64_t) pal_wall_time_ms(),
                                         OPSLET_ERR_UNAUTHORIZED, emsg, &elen);
    if (err != NULL) {
        http_server_reply_json_signed(c, 401, sign_401 ? req_ctx : NULL, include_ts,
                                      err, elen, close_conn);
        free(err);
    } else {
        mg_http_reply(c, 401, close_conn ? "Connection: close\r\n" : "", "unauthorized\n");
        if (close_conn) {
            c->is_draining = 1;
        }
    }
}

/* Route authenticated HTTP requests: CORS preflight, /v1/ws upgrade (when in
 * http+ws mode), POST /v1/rpc, GET /v1/tasks/{id}/log, and GET /v1/file.
 * Streaming PUT /v1/file is intercepted earlier on MG_EV_HTTP_HDRS. */
static void handle_http_msg(struct mg_connection *c, http_conn_state_t *st,
                            struct mg_http_message *hm, bool preauthed) {
    char task_id[64];
    opslet_sec_http_req_ctx_t *req_ctx = &st->rpc_req_ctx;
    opslet_sec_http_rc_t auth_rc;

#if OPSLET_ENABLE_CORS
    if (mg_strcasecmp(hm->method, mg_str("OPTIONS")) == 0) {
        char cors[640];
        http_server_build_cors_hdrs(cors, sizeof(cors), true);
        mg_http_reply(c, 204, cors, "%s", "");
        return;
    }
#endif

    if (mg_strcmp(hm->uri, mg_str("/v1/ws")) == 0) {
#if OPSLET_ENABLE_WS_SERVER
        if (g_hs.cfg != NULL && (g_hs.cfg->transports & OPSLET_TRANS_WS_SRV) != 0u) {
            ws_server_handle_upgrade(c, hm);
            return;
        }
#endif
        {
            struct mg_str *upgrade = mg_http_get_header(hm, "Upgrade");
            if (upgrade != NULL && mg_strcasecmp(*upgrade, mg_str("websocket")) == 0) {
                mg_http_reply(c, 501, "Connection: close\r\n",
                              "WebSocket transport is disabled on this node\n");
                c->is_draining = 1;
                return;
            }
        }
    }

    st->has_rpc_req_ctx = false;
    if (preauthed) {
        char body_sha[65];
        const char *actual_sha;
        if (hm->body.len == 0u) {
            actual_sha = OPSLET_SEC_EMPTY_SHA256_HEX;
        } else {
            opslet_sec_sha256_hex(hm->body.buf, hm->body.len, body_sha);
            actual_sha = body_sha;
        }
        auth_rc = opslet_sec_ct_equal(actual_sha, req_ctx->req_content_sha256, 64u)
                      ? OPSLET_SEC_HTTP_OK
                      : OPSLET_SEC_HTTP_ERR_BODY_HASH;
    } else {
        auth_rc = dispatcher_verify_http_req(hm, true, req_ctx);
    }
    if (auth_rc != OPSLET_SEC_HTTP_OK) {
        reply_http_auth_error(c, hm, auth_rc, req_ctx, false);
        return;
    }

    if (mg_strcasecmp(hm->method, mg_str("POST")) == 0 &&
        mg_strcmp(hm->uri, mg_str("/v1/rpc")) == 0) {
        uint64_t ch_id;
        struct mg_str *cc = mg_http_get_header(hm, "Connection");
        st->rpc_close_after_reply = (cc != NULL && mg_strcasecmp(*cc, mg_str("close")) == 0);
        st->has_rpc_req_ctx = true;
        memset(&st->rpc_ch, 0, sizeof(st->rpc_ch));
        st->rpc_ch.kind = TRANSPORT_CH_HTTP_SRV;
        st->rpc_ch.can_stream = false;
        st->rpc_ch.default_stream = false;
        st->rpc_ch.use_http_xfer = false;
        st->rpc_ch.impl = st;
        st->rpc_ch.send_ctrl = http_rpc_send_ctrl;
        st->rpc_ch.send_frame = http_rpc_send_frame;

        ch_id = transport_mgr_register_channel(&st->rpc_ch);
        if (ch_id == 0u) {
            size_t elen = 0u;
            char *err = opslet_envelope_build_resp_err("-", "sys.rpc", (int64_t) pal_wall_time_ms(),
                                                       OPSLET_ERR_BUSY, "too many concurrent requests",
                                                       &elen);
            st->has_rpc_req_ctx = false;
            if (err != NULL) {
                reply_json_signed(c, 503, req_ctx, false, err, elen);
                free(err);
            } else {
                mg_http_reply(c, 503, "", "busy\n");
            }
            return;
        }

        {
            char *dec_alloc = NULL;
            const char *body_ptr = NULL;
            size_t body_len = 0u;
            if (!http_srv_decrypt_req_body(req_ctx, hm->body, &dec_alloc, &body_ptr, &body_len)) {
                st->has_rpc_req_ctx = false;
                transport_mgr_unregister_channel(ch_id, false);
                mg_http_reply(c, 500, "Connection: close\r\n", "internal error\n");
                c->is_draining = 1;
                return;
            }
            dispatcher_handle_ctrl(ch_id, body_ptr, body_len);
            free(dec_alloc);
        }
        /* If still registered, response is deferred (sync exec.run); c->pfn_data remains non-NULL. */
        return;
    }

    if (mg_strcasecmp(hm->method, mg_str("GET")) == 0 &&
        parse_task_log_uri(hm->uri, task_id, sizeof(task_id))) {
#if OPSLET_ENABLE_EXEC
        uint64_t offset = parse_query_u64(&hm->query, "offset", 0u);
        uint64_t limit64 = parse_query_u64(&hm->query, "limit", 32768u);
        uint32_t limit = (limit64 > 65536u) ? 65536u : (uint32_t) limit64;
        int http_status = 200;
        size_t rlen = 0u;
        char *resp = exec_mgr_build_log_resp("http-log", task_id, offset, limit,
                                             &http_status, &rlen);
        if (resp != NULL) {
            reply_json_signed(c, http_status, req_ctx, false, resp, rlen);
            free(resp);
        } else {
            mg_http_reply(c, 500, "", "internal error\n");
        }
#else
        size_t elen = 0u;
        char *err = opslet_envelope_build_resp_err("http-log", "exec.log",
                                                   (int64_t) pal_wall_time_ms(),
                                                   OPSLET_ERR_NOT_SUPPORTED,
                                                   "exec module disabled", &elen);
        if (err != NULL) {
            reply_json_signed(c, 501, req_ctx, false, err, elen);
            free(err);
        } else {
            mg_http_reply(c, 501, "", "not supported\n");
        }
#endif
        return;
    }

    if (mg_strcasecmp(hm->method, mg_str("GET")) == 0 &&
        mg_strcmp(hm->uri, mg_str("/v1/file")) == 0) {
#if OPSLET_ENABLE_FILE_XFER
        file_http_start_get(c, hm, req_ctx, &st->file_ctx);
#else
        size_t elen = 0u;
        char *err = opslet_envelope_build_resp_err("-", "file.get",
                                                   (int64_t) pal_wall_time_ms(),
                                                   OPSLET_ERR_NOT_SUPPORTED,
                                                   "file module disabled", &elen);
        if (err != NULL) {
            reply_json_signed(c, 501, req_ctx, false, err, elen);
            free(err);
        } else {
            mg_http_reply(c, 501, "", "not supported\n");
        }
#endif
        return;
    }

    if (mg_strcasecmp(hm->method, mg_str("POST")) == 0 &&
        mg_strcmp(hm->uri, mg_str("/v1/file/upload/init")) == 0) {
#if OPSLET_ENABLE_FILE_XFER
        char *dec_alloc = NULL;
        const char *body_ptr = NULL;
        size_t body_len = 0u;
        if (!http_srv_decrypt_req_body(req_ctx, hm->body, &dec_alloc, &body_ptr, &body_len)) {
            mg_http_reply(c, 500, "Connection: close\r\n", "internal error\n");
            c->is_draining = 1;
            return;
        }
        file_http_handle_upload_init(c, body_ptr, body_len, req_ctx);
        free(dec_alloc);
#else
        size_t elen = 0u;
        char *err = opslet_envelope_build_resp_err("-", "file.put",
                                                   (int64_t) pal_wall_time_ms(),
                                                   OPSLET_ERR_NOT_SUPPORTED,
                                                   "file module disabled", &elen);
        if (err != NULL) {
            reply_json_signed(c, 501, req_ctx, false, err, elen);
            free(err);
        } else {
            mg_http_reply(c, 501, "", "not supported\n");
        }
#endif
        return;
    }

    if (mg_strcasecmp(hm->method, mg_str("POST")) == 0) {
        char upload_id[33];
        if (parse_upload_commit_uri(hm->uri, upload_id, sizeof(upload_id))) {
#if OPSLET_ENABLE_FILE_XFER
            char *dec_alloc = NULL;
            const char *body_ptr = NULL;
            size_t body_len = 0u;
            if (!http_srv_decrypt_req_body(req_ctx, hm->body, &dec_alloc, &body_ptr, &body_len)) {
                mg_http_reply(c, 500, "Connection: close\r\n", "internal error\n");
                c->is_draining = 1;
                return;
            }
            file_http_handle_upload_commit(c, body_ptr, body_len, req_ctx, upload_id);
            free(dec_alloc);
#else
            size_t elen = 0u;
            char *err = opslet_envelope_build_resp_err("-", "file.put",
                                                       (int64_t) pal_wall_time_ms(),
                                                       OPSLET_ERR_NOT_SUPPORTED,
                                                       "file module disabled", &elen);
            if (err != NULL) {
                reply_json_signed(c, 501, req_ctx, false, err, elen);
                free(err);
            } else {
                mg_http_reply(c, 501, "", "not supported\n");
            }
#endif
            return;
        }
    }

    if (mg_strcasecmp(hm->method, mg_str("DELETE")) == 0) {
        char upload_id[33];
#if OPSLET_ENABLE_FILE_XFER
        if (file_http_is_upload_seg_uri(hm->uri, upload_id, sizeof(upload_id))) {
            file_http_handle_upload_abort(c, req_ctx, upload_id);
            return;
        }
#else
        (void) upload_id;
#endif
    }

    if (mg_strcasecmp(hm->method, mg_str("PUT")) == 0) {
#if OPSLET_ENABLE_FILE_XFER
        if (file_http_is_upload_seg_uri(hm->uri, NULL, 0u)) {
            size_t elen = 0u;
            char *err = opslet_envelope_build_resp_err("-", "file.put",
                                                       (int64_t) pal_wall_time_ms(),
                                                       OPSLET_ERR_BAD_REQUEST,
                                                       "unexpected pipelined file upload request",
                                                       &elen);
            if (err != NULL) {
                http_server_reply_json_signed(c, 400, req_ctx, false, err, elen, true);
                free(err);
            } else {
                mg_http_reply(c, 400, "Connection: close\r\n", "bad request\n");
                c->is_draining = 1;
            }
            return;
        }
#endif
    }

    {
        size_t elen = 0u;
        char *err = opslet_envelope_build_resp_err("-", "http.route", (int64_t) pal_wall_time_ms(),
                                                   OPSLET_ERR_NOT_FOUND, "not found", &elen);
        if (err != NULL) {
            reply_json_signed(c, 404, req_ctx, false, err, elen);
            free(err);
        } else {
            mg_http_reply(c, 404, "", "not found\n");
        }
    }
}

static void http_server_ev_handler(struct mg_connection *c, int ev, void *ev_data) {
    http_conn_state_t *st;

    if (c->is_listening) {
        return;
    }

    if (g_hs.shutting_down && ev != MG_EV_CLOSE) {
        c->is_closing = 1;
        return;
    }

    if (ev == MG_EV_ACCEPT) {
        uint64_t now_ms;
        if (g_hs.draining) {
            c->is_closing = 1;
            return;
        }
        if (g_hs.active_conns >= HTTP_SRV_MAX_CONNS) {
            OPSLET_LOGW("http-srv", "connection limit reached conn=%llu max=%u",
                        (unsigned long long) c->id, (unsigned) HTTP_SRV_MAX_CONNS);
            c->is_closing = 1;
            return;
        }
        st = (http_conn_state_t *) calloc(1, sizeof(*st));
        if (st == NULL) {
            c->is_closing = 1;
            return;
        }
        g_hs.active_conns++;
        now_ms = pal_time_ms();
        st->conn = c;
        st->created_ms = now_ms;
        st->last_active_ms = now_ms;
        st->hdr_start_ms = now_ms;
        set_conn_state(c, st);
        if (g_hs.cfg != NULL && mg_url_is_ssl(g_hs.cfg->listen_addr)) {
            if (transport_tls_init_conn(c, g_hs.cfg->listen_addr, true) != 0 || c->is_closing) {
                c->is_closing = 1;
                return;
            }
        }
        return;
    }

#if OPSLET_ENABLE_WS_SERVER
    if (c->is_websocket &&
        (ev == MG_EV_READ || ev == MG_EV_WS_OPEN || ev == MG_EV_WS_MSG || ev == MG_EV_WS_CTL)) {
        ws_server_handle_event(c, ev, ev_data);
        return;
    }
#endif

    st = get_conn_state(c);
    if (st == NULL) {
        return;
    }

    if (ev == MG_EV_HTTP_HDRS) {
        struct mg_http_message *hm = (struct mg_http_message *) ev_data;
        bool has_cl = false;
        uint64_t cl_val = 0u;
        bool has_te = false;
        bool is_chunked = false;
        int hdr_rc;
        bool is_file_put;
        bool has_body;
        uint64_t now_ms;

        if (g_hs.draining) {
            mg_http_reply(c, 503, "Connection: close\r\n", "%s\n", dispatcher_draining_reason());
            c->is_draining = 1;
            c->pfn = NULL;
            c->recv.len = 0u;
            return;
        }

        /* Mongoose re-fires MG_EV_HTTP_HDRS on every MG_EV_READ and MG_EV_POLL
         * while waiting for the body; run header validation & pre-auth once. */
        if (st->hdr_done) {
            return;
        }

        now_ms = pal_time_ms();
        st->last_active_ms = now_ms;
        st->body_start_ms = now_ms;
        st->got_hdrs = true;
        st->hdr_done = true;
        st->preauth_ok = false;

        if (hm->method.buf != NULL && hm->method.len >= 5u &&
            mg_strcasecmp(mg_str_n(hm->method.buf, 5u), mg_str("HTTP/")) == 0) {
            mg_http_reply(c, 400, "Connection: close\r\n", "Bad Request\n");
            c->is_draining = 1;
            c->pfn = NULL;
            c->recv.len = 0u;
            return;
        }

        hdr_rc = dispatcher_validate_http_headers(hm, &has_cl, &cl_val, &has_te, &is_chunked);
        if (hdr_rc != 0) {
            mg_http_reply(c, hdr_rc, "Connection: close\r\n", "%s\n",
                          hdr_rc == 431 ? "Request Header Fields Too Large" : "Bad Request");
            c->is_draining = 1;
            c->pfn = NULL;
            c->recv.len = 0u;
            return;
        }

#if OPSLET_ENABLE_FILE_XFER
        is_file_put = (mg_strcasecmp(hm->method, mg_str("PUT")) == 0 &&
                       file_http_is_upload_seg_uri(hm->uri, NULL, 0u));
#else
        is_file_put = false;
#endif
        if (!is_file_put && has_cl && cl_val > HTTP_SRV_MAX_BODY_SIZE) {
            OPSLET_LOGD("http-srv", "request body too large conn=%llu status=413",
                        (unsigned long long) c->id);
            mg_http_reply(c, 413, "Connection: close\r\n", "Payload Too Large\n");
            c->is_draining = 1;
            c->pfn = NULL;
            c->recv.len = 0u;
            return;
        }
#if OPSLET_ENABLE_FILE_XFER
        if (is_file_put && st->file_ctx == NULL) {
            if (file_http_try_start_put(c, hm, &st->file_ctx)) {
                return;
            }
        }
#endif
        if (!has_cl && !has_te &&
            (mg_strcasecmp(hm->method, mg_str("POST")) == 0 ||
             mg_strcasecmp(hm->method, mg_str("PUT")) == 0)) {
            mg_http_reply(c, 411, "Connection: close\r\n", "Length Required\n");
            c->is_draining = 1;
            c->pfn = NULL;
            c->recv.len = 0u;
            return;
        }
        has_body = is_chunked || (has_cl && cl_val > 0u);
        if (has_body) {
            bool is_cors_options = false;
            bool is_ws_uri = (mg_strcmp(hm->uri, mg_str("/v1/ws")) == 0);
#if OPSLET_ENABLE_CORS
            is_cors_options = (mg_strcasecmp(hm->method, mg_str("OPTIONS")) == 0);
#endif
            if (is_cors_options || is_ws_uri) {
                mg_http_reply(c, 400, "Connection: close\r\n", "Bad Request\n");
                c->is_draining = 1;
                c->pfn = NULL;
                c->recv.len = 0u;
                return;
            }
            {
                opslet_sec_http_rc_t auth_rc =
                    dispatcher_verify_http_req(hm, false, &st->rpc_req_ctx);
                if (auth_rc != OPSLET_SEC_HTTP_OK) {
                    reply_http_auth_error(c, hm, auth_rc, &st->rpc_req_ctx, true);
                    c->is_draining = 1;
                    c->pfn = NULL;
                    c->recv.len = 0u;
                    return;
                }
                st->preauth_ok = true;
            }
        }
    } else if (ev == MG_EV_HTTP_MSG) {
        struct mg_http_message *hm = (struct mg_http_message *) ev_data;
        bool preauthed = st->preauth_ok;
        st->preauth_ok = false;
        st->hdr_done = false;
        st->hdr_start_ms = 0u;
        st->body_start_ms = 0u;
        if (g_hs.draining) {
            mg_http_reply(c, 503, "Connection: close\r\n", "%s\n", dispatcher_draining_reason());
            c->is_draining = 1;
            c->pfn = NULL;
            c->recv.len = 0u;
            return;
        }
        st->last_active_ms = pal_time_ms();
        if (hm != NULL && hm->body.len > HTTP_SRV_MAX_BODY_SIZE) {
            OPSLET_LOGD("http-srv", "request body too large conn=%llu status=413",
                        (unsigned long long) c->id);
            mg_http_reply(c, 413, "Connection: close\r\n", "Payload Too Large\n");
            c->is_draining = 1;
            return;
        }
        handle_http_msg(c, st, hm, preauthed);
    } else if (ev == MG_EV_READ || ev == MG_EV_WRITE || ev == MG_EV_POLL || ev == MG_EV_ERROR) {
        if (ev == MG_EV_READ || ev == MG_EV_WRITE) {
            if (ev == MG_EV_READ && !c->is_websocket && c->is_draining) {
                c->recv.len = 0u;
                return;
            }
            st->last_active_ms = pal_time_ms();
            if (ev == MG_EV_READ && !c->is_websocket) {
                if (!st->hdr_done && st->hdr_start_ms == 0u && c->recv.len > 0u) {
                    st->hdr_start_ms = st->last_active_ms;
                }
                if (!st->hdr_done && st->rpc_ch.id == 0u &&
#if OPSLET_ENABLE_FILE_XFER
                    st->file_ctx == NULL &&
#endif
                    c->recv.len > HTTP_SRV_MAX_HDR_BUF) {
                    OPSLET_LOGD("http-srv", "request headers too large conn=%llu status=431",
                                (unsigned long long) c->id);
                    mg_http_reply(c, 431, "Connection: close\r\n",
                                  "Request Header Fields Too Large\n");
                    c->is_draining = 1;
                    c->pfn = NULL;
                    c->recv.len = 0u;
                    return;
                }
#if OPSLET_ENABLE_FILE_XFER
                if (st->file_ctx == NULL && c->recv.len > HTTP_SRV_MAX_BODY_SIZE + 16384u) {
                    OPSLET_LOGD("http-srv", "buffered request too large conn=%llu status=413",
                                (unsigned long long) c->id);
                    mg_http_reply(c, 413, "Connection: close\r\n", "Payload Too Large\n");
                    c->is_draining = 1;
                    c->pfn = NULL;
                    c->recv.len = 0u;
                    return;
                }
#else
                if (c->recv.len > HTTP_SRV_MAX_BODY_SIZE + 16384u) {
                    mg_http_reply(c, 413, "Connection: close\r\n", "Payload Too Large\n");
                    c->is_draining = 1;
                    c->pfn = NULL;
                    c->recv.len = 0u;
                    return;
                }
#endif
            }
        }
#if OPSLET_ENABLE_FILE_XFER
        if (st->file_ctx != NULL) {
            file_http_handle_event(c, ev, &st->file_ctx);
            return;
        }
#endif
        if (ev == MG_EV_POLL && !c->is_websocket && !c->is_closing) {
            uint64_t now_ms = pal_time_ms();
            if (c->is_draining) {
                if (now_ms >= st->last_active_ms &&
                    (now_ms - st->last_active_ms) >= HTTP_SRV_DRAIN_TIMEOUT_MS) {
                    OPSLET_LOGD("http-srv", "drain timeout conn=%llu", (unsigned long long) c->id);
                    c->is_closing = 1;
                }
            } else if (st->rpc_ch.id == 0u) {
                if (!st->got_hdrs) {
                    if (now_ms >= st->created_ms &&
                        (now_ms - st->created_ms) >= HTTP_SRV_HDR_TIMEOUT_MS) {
                        OPSLET_LOGD("http-srv", "header timeout conn=%llu",
                                    (unsigned long long) c->id);
                        c->is_closing = 1;
                    }
                } else if (!st->hdr_done && st->hdr_start_ms != 0u) {
                    if (now_ms >= st->hdr_start_ms &&
                        (now_ms - st->hdr_start_ms) >= HTTP_SRV_HDR_TIMEOUT_MS) {
                        OPSLET_LOGD("http-srv", "header timeout conn=%llu",
                                    (unsigned long long) c->id);
                        c->is_closing = 1;
                    }
                } else if (st->hdr_done) {
                    if ((now_ms >= st->last_active_ms &&
                         (now_ms - st->last_active_ms) >= HTTP_SRV_HDR_TIMEOUT_MS) ||
                        (st->body_start_ms != 0u && now_ms >= st->body_start_ms &&
                         (now_ms - st->body_start_ms) >= HTTP_SRV_BODY_TIMEOUT_MS)) {
                        OPSLET_LOGD("http-srv", "body timeout conn=%llu",
                                    (unsigned long long) c->id);
                        c->is_closing = 1;
                    }
                } else if (now_ms >= st->last_active_ms &&
                           (now_ms - st->last_active_ms) >= HTTP_SRV_IDLE_TIMEOUT_MS) {
                    OPSLET_LOGD("http-srv", "idle timeout conn=%llu",
                                (unsigned long long) c->id);
                    c->is_closing = 1;
                }
            }
        }
    } else if (ev == MG_EV_CLOSE) {
#if OPSLET_ENABLE_WS_SERVER
        if (c->is_websocket) {
            ws_server_handle_event(c, ev, ev_data);
        }
#endif
#if OPSLET_ENABLE_FILE_XFER
        if (st->file_ctx != NULL) {
            file_http_cleanup_conn(&st->file_ctx);
        }
#endif
        if (st->rpc_ch.id != 0u) {
            transport_mgr_unregister_channel(st->rpc_ch.id, true);
        }
        if (g_hs.active_conns > 0u) {
            g_hs.active_conns--;
        }
        free(st);
        set_conn_state(c, NULL);
    }
}

static int http_server_init(struct mg_mgr *mgr, const opslet_config_t *cfg) {
    char listen_redacted[320];
    memset(&g_hs, 0, sizeof(g_hs));
    g_hs.mgr = mgr;
    g_hs.cfg = cfg;
    opslet_log_redact_url(cfg->listen_addr, listen_redacted, sizeof(listen_redacted));
    g_hs.listener = mg_http_listen(mgr, cfg->listen_addr, http_server_ev_handler, NULL);
    if (g_hs.listener == NULL) {
        OPSLET_LOGE("http-srv", "failed to listen on '%s'", listen_redacted);
        return -1;
    }
    OPSLET_LOGI("http-srv", "listening on '%s' transport=%s", listen_redacted,
                (cfg->transports & OPSLET_TRANS_WS_SRV) != 0u ? "http+ws" : "http");
    return 0;
}

static void http_server_tick(uint64_t now_ms) {
#if OPSLET_ENABLE_WS_SERVER
    ws_server_tick_slots(now_ms);
#else
    (void) now_ms;
#endif
}

static void http_server_begin_drain(uint64_t reload_ch_id) {
    (void) reload_ch_id;
    g_hs.draining = true;
    if (g_hs.listener != NULL) {
        g_hs.listener->is_closing = 1;
        g_hs.listener = NULL;
    }
#if OPSLET_ENABLE_WS_SERVER
    ws_server_begin_drain_slots();
#endif
}

static bool http_server_is_drained(bool *out_is_rev_http) {
    struct mg_connection *c;
    if (out_is_rev_http != NULL) {
        *out_is_rev_http = false;
    }
    if (g_hs.mgr != NULL) {
        for (c = g_hs.mgr->conns; c != NULL; c = c->next) {
            if (c->fn == http_server_ev_handler && !c->is_listening && !c->is_closing) {
                if ((c->is_draining || c->is_websocket) && c->send.len > 0u) {
                    return false;
                }
            }
        }
    }
#if OPSLET_ENABLE_WS_SERVER
    if (!ws_server_is_drained_slots()) {
        return false;
    }
#endif
    return true;
}

static void http_server_stop_ingress(void) {
    struct mg_connection *c;
    g_hs.shutting_down = true;
    g_hs.draining = true;
    if (g_hs.listener != NULL) {
        g_hs.listener->is_closing = 1;
        g_hs.listener = NULL;
    }
    if (g_hs.mgr != NULL) {
        for (c = g_hs.mgr->conns; c != NULL; c = c->next) {
            if (c->fn == http_server_ev_handler) {
                c->is_closing = 1;
                c->pfn = NULL;
            }
        }
    }
#if OPSLET_ENABLE_WS_SERVER
    ws_server_stop_ingress_slots();
#endif
}

static void http_server_shutdown(void) {
    http_server_stop_ingress();
#if OPSLET_ENABLE_WS_SERVER
    ws_server_cleanup_slots();
#endif
    g_hs.listener = NULL;
    g_hs.cfg = NULL;
    g_hs.mgr = NULL;
}

const transport_ops_t g_http_server_ops = {
    http_server_init,
    http_server_tick,
    http_server_shutdown,
    http_server_begin_drain,
    http_server_is_drained,
    http_server_stop_ingress,
};
