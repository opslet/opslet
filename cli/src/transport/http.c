/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#else
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "client_internal.h"

#include "opslet/fmt.h"
#include "opslet/dns.h"
#include "opslet/log.h"
#include "opslet/pal.h"
#include "opslet/sec.h"

#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * HTTP authentication & response verification helpers
 * ========================================================================= */

bool cli_http_build_auth_headers(const cli_client_t *cli,
                                 const char *method, const char *full_url,
                                 const char *content_sha256_hex,
                                 const char *preset_req_nonce,
                                 char out_req_nonce[33],
                                 char *out_hdrs, size_t out_hdrs_cap) {
    if (out_req_nonce != NULL) {
        out_req_nonce[0] = '\0';
    }
    if (out_hdrs != NULL && out_hdrs_cap > 0u) {
        out_hdrs[0] = '\0';
    }
    if (cli == NULL) {
        return false;
    }
    return opslet_sec_http_build_client_req_headers_ex(
        cli->token, NULL, cli->encrypt, cli->clock_offset_ms,
        method, full_url, NULL, 0u, content_sha256_hex, preset_req_nonce,
        out_req_nonce, out_hdrs, out_hdrs_cap);
}

bool cli_http_verify_resp(cli_client_t *cli, struct mg_http_message *hm,
                          const char *method, const char *full_url,
                          const char *req_nonce, bool check_body,
                          char out_expected_sha[65], char out_resp_nonce[33],
                          bool *out_calibrated) {
    if (out_calibrated != NULL) {
        *out_calibrated = false;
    }
    if (out_expected_sha != NULL) {
        out_expected_sha[0] = '\0';
    }
    if (out_resp_nonce != NULL) {
        out_resp_nonce[0] = '\0';
    }
    if (cli == NULL) {
        return false;
    }
    return opslet_sec_http_verify_client_resp_ex(
        cli->token, NULL, cli->encrypt, hm, method,
        full_url != NULL ? mg_url_uri(full_url) : NULL,
        req_nonce, check_body, out_expected_sha, out_resp_nonce,
        &cli->clock_offset_ms, out_calibrated);
}

bool cli_http_decrypt_resp_body(const cli_client_t *cli,
                                const char *req_nonce, const char *resp_nonce,
                                const char *wire, size_t wire_len,
                                char **out_body) {
    char *buf;
    if (out_body == NULL) {
        return false;
    }
    *out_body = NULL;
    buf = (char *) malloc(wire_len + 1u);
    if (buf == NULL) {
        return false;
    }
    if (wire_len == 0u) {
        buf[0] = '\0';
        *out_body = buf;
        return true;
    }
    if (cli == NULL || !cli->encrypt) {
        memcpy(buf, wire, wire_len);
        buf[wire_len] = '\0';
        *out_body = buf;
        return true;
    }
    {
        uint8_t key[OPSLET_SEC_KEY_SIZE];
        uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE];
        opslet_chacha20_ctx_t chacha;

        if (req_nonce == NULL || resp_nonce == NULL ||
            opslet_sec_http_derive_resp_key(
                cli->token, strlen(cli->token), "", 0u,
                req_nonce, resp_nonce, key, nonce) != 0) {
            free(buf);
            return false;
        }
        opslet_chacha20_init(&chacha, key, nonce, 0u);
        opslet_sec_wipe(key, sizeof(key));
        opslet_sec_wipe(nonce, sizeof(nonce));
        if (opslet_chacha20_update(&chacha, (const uint8_t *) wire,
                                   (uint8_t *) buf, wire_len) != 0) {
            opslet_chacha20_wipe(&chacha);
            free(buf);
            return false;
        }
        opslet_chacha20_wipe(&chacha);
        buf[wire_len] = '\0';
        *out_body = buf;
        return true;
    }
}

/* =========================================================================
 * Simple synchronous HTTP request helper (POST /v1/rpc, GET /v1/tasks/.../log)
 * ========================================================================= */

typedef struct {
    cli_client_t *cli;
    const char   *method;
    const char   *url;
    const char   *content_type;
    const char   *req_body;
    size_t        req_len;
    char          req_sha256[65];
    const char   *preset_req_nonce;
    char          req_nonce[33];

    bool   done;
    bool   conn_closed;
    bool   resp_sig_ok;
    bool   clock_calibrated;
    int    http_status;
    char  *resp_body;
    size_t resp_len;
    char   net_err[128];
} http_simple_ctx_t;

static void http_simple_ev_handler(struct mg_connection *c, int ev, void *ev_data) {
    http_simple_ctx_t *ctx = (http_simple_ctx_t *) c->fn_data;
    if (ctx == NULL) {
        return;
    }

    if (ev == MG_EV_CONNECT) {
        char host_hdr[300];
        char auth_hdrs[512];
        struct mg_str host = (opslet_url_host_header(ctx->url, host_hdr, sizeof(host_hdr)) == 0)
                                 ? mg_str(host_hdr)
                                 : mg_url_host(ctx->url);
        const char *uri = mg_url_uri(ctx->url);
        if (mg_url_is_ssl(ctx->url)) {
            cli_tls_init_conn(ctx->cli, c, ctx->url);
            if (c->is_closing) {
                return;
            }
        }
        if (!cli_http_build_auth_headers(ctx->cli, ctx->method, ctx->url,
                                         ctx->req_sha256, ctx->preset_req_nonce,
                                         ctx->req_nonce,
                                         auth_hdrs, sizeof(auth_hdrs))) {
            opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s", "failed to sign HTTP request");
            ctx->done = true;
            c->is_closing = 1;
            return;
        }
        mg_printf(c,
                  "%s %s HTTP/1.1\r\n"
                  "Host: %.*s\r\n"
                  "%s",
                  ctx->method, uri, (int) host.len, host.buf, auth_hdrs);
        if (ctx->content_type != NULL) {
            mg_printf(c, "Content-Type: %s\r\n", ctx->content_type);
        }
        if (strcmp(ctx->method, "POST") == 0 || strcmp(ctx->method, "PUT") == 0) {
            mg_printf(c, "Content-Length: %lu\r\n", (unsigned long) ctx->req_len);
        }
        mg_printf(c, "Connection: close\r\n\r\n");
        if (ctx->req_len > 0u && ctx->req_body != NULL) {
            mg_send(c, ctx->req_body, ctx->req_len);
        }
    } else if (ev == MG_EV_HTTP_MSG) {
        struct mg_http_message *hm = (struct mg_http_message *) ev_data;
        char resp_nonce[33];
        if (ctx->done) {
            return;
        }
        free(ctx->resp_body);
        ctx->resp_body = NULL;
        ctx->resp_len = 0u;
        ctx->http_status = mg_http_status(hm);
        ctx->resp_sig_ok = cli_http_verify_resp(ctx->cli, hm, ctx->method, ctx->url,
                                                ctx->req_nonce, true, NULL, resp_nonce,
                                                &ctx->clock_calibrated);
        if (ctx->resp_sig_ok && ctx->cli->encrypt) {
            if (cli_http_decrypt_resp_body(ctx->cli, ctx->req_nonce, resp_nonce,
                                           hm->body.buf, hm->body.len, &ctx->resp_body)) {
                ctx->resp_len = hm->body.len;
            } else {
                ctx->resp_sig_ok = false;
            }
        } else {
            ctx->resp_body = (char *) malloc(hm->body.len + 1u);
            if (ctx->resp_body != NULL) {
                if (hm->body.len > 0u) {
                    memcpy(ctx->resp_body, hm->body.buf, hm->body.len);
                }
                ctx->resp_body[hm->body.len] = '\0';
                ctx->resp_len = hm->body.len;
            }
        }
        ctx->done = true;
        c->is_closing = 1;
    } else if (ev == MG_EV_ERROR) {
        if (ev_data != NULL) {
            opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s", (const char *) ev_data);
        }
    } else if (ev == MG_EV_CLOSE) {
        ctx->conn_closed = true;
        ctx->done = true;
        c->fn_data = NULL;
    }
}

void http_detach_conn(cli_client_t *cli, struct mg_connection *c, bool conn_closed) {
    if (!conn_closed && c != NULL) {
        c->fn_data = NULL;
        c->is_closing = 1;
        mg_mgr_poll(&cli->mgr, 0);
    }
}

/* Execute a short HTTP request/response with bounded connect/total deadlines,
 * SIGINT cancellation, response HMAC verification, and 1-shot clock skew retry. */
int http_do_simple(cli_client_t *cli, const char *method, const char *url,
                          const char *content_type, const char *req_body, size_t req_len,
                          uint32_t timeout_ms, bool allow_sigint_cancel,
                          int *out_status, char **out_body, size_t *out_len, cli_err_t *err) {
    http_simple_ctx_t ctx;
    struct mg_connection *c;
    uint64_t start_ms;
    uint64_t eff_timeout_ms;
    uint64_t deadline;
    uint64_t connect_deadline;

    char connect_url[1024];
    char req_sha[65];
    int rrc;
    int attempt;

    if (!cli->encrypt && req_body != NULL && req_len > 0u) {
        opslet_sec_sha256_hex(req_body, req_len, req_sha);
    } else {
        memcpy(req_sha, OPSLET_SEC_EMPTY_SHA256_HEX, 65u);
    }

    *out_status = 0;
    *out_body = NULL;
    *out_len = 0u;

    start_ms = pal_time_ms();
    eff_timeout_ms = (uint64_t) (timeout_ms > 0u ? timeout_ms : cli->timeout_ms);
    deadline = start_ms + eff_timeout_ms;
    connect_deadline = start_ms + ((cli->timeout_ms > 0u && cli->timeout_ms < eff_timeout_ms)
                                       ? (uint64_t) cli->timeout_ms
                                       : eff_timeout_ms);

    rrc = cli_ensure_host_resolved(cli, (uint32_t) (connect_deadline - start_ms),
                                   allow_sigint_cancel, err);
    if (rrc != CLI_OK) {
        return rrc;
    }
    if (cli_build_connect_http_url(cli, url, connect_url, sizeof(connect_url)) != 0) {
        set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "request URL too long");
        return CLI_E_PROTO;
    }

    for (attempt = 0; attempt < 2; attempt++) {
        uint8_t *enc_body = NULL;
        char preset_nonce[33];

        memset(&ctx, 0, sizeof(ctx));
        ctx.cli = cli;
        ctx.method = method;
        ctx.url = url;
        ctx.content_type = content_type;
        ctx.req_body = req_body;
        ctx.req_len = req_len;
        memcpy(ctx.req_sha256, req_sha, 65u);

        if (cli->encrypt && req_body != NULL && req_len > 0u) {
            uint8_t key[OPSLET_SEC_KEY_SIZE];
            uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE];
            opslet_chacha20_ctx_t chacha;

            if (opslet_sec_gen_nonce_hex(preset_nonce) != 0 ||
                opslet_sec_http_derive_req_key(
                    cli->token, strlen(cli->token), "", 0u,
                    preset_nonce, key, nonce) != 0) {
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to derive request encryption key");
                return CLI_E_PROTO;
            }
            enc_body = (uint8_t *) malloc(req_len);
            if (enc_body == NULL) {
                opslet_sec_wipe(key, sizeof(key));
                opslet_sec_wipe(nonce, sizeof(nonce));
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
                return CLI_E_PROTO;
            }
            opslet_chacha20_init(&chacha, key, nonce, 0u);
            opslet_sec_wipe(key, sizeof(key));
            opslet_sec_wipe(nonce, sizeof(nonce));
            if (opslet_chacha20_update(&chacha, (const uint8_t *) req_body, enc_body, req_len) != 0) {
                opslet_chacha20_wipe(&chacha);
                free(enc_body);
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to encrypt HTTP request body");
                return CLI_E_PROTO;
            }
            opslet_chacha20_wipe(&chacha);
            opslet_sec_sha256_hex(enc_body, req_len, ctx.req_sha256);
            ctx.req_body = (const char *) enc_body;
            ctx.content_type = "application/octet-stream";
            ctx.preset_req_nonce = preset_nonce;
        }

        c = mg_http_connect(&cli->mgr, connect_url, http_simple_ev_handler, &ctx);
        if (c == NULL) {
            free(enc_body);
            cli_invalidate_host_resolved(cli);
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to create HTTP connection");
            return CLI_E_NET;
        }

        while (!ctx.done) {
            uint64_t now_ms = pal_time_ms();
            if (allow_sigint_cancel && cli_sigint_pending()) {
                http_detach_conn(cli, c, ctx.conn_closed);
                free(enc_body);
                free(ctx.resp_body);
                set_cli_err(err, OPSLET_ERR_TIMEOUT, "interrupted");
                return CLI_E_INTERRUPTED;
            }
            if (now_ms >= deadline ||
                (!ctx.conn_closed && (c->is_connecting || c->is_resolving || c->is_tls_hs) &&
                 now_ms >= connect_deadline)) {
                if (!ctx.conn_closed && (c->is_connecting || c->is_resolving || c->is_tls_hs)) {
                    cli_invalidate_host_resolved(cli);
                }
                http_detach_conn(cli, c, ctx.conn_closed);
                free(enc_body);
                free(ctx.resp_body);
                set_cli_err(err, OPSLET_ERR_TIMEOUT, "HTTP request timed out");
                return CLI_E_TIMEOUT;
            }
            mg_mgr_poll(&cli->mgr, 20);
        }

        http_detach_conn(cli, c, ctx.conn_closed);
        free(enc_body);

        if (ctx.http_status == 0) {
            cli_invalidate_host_resolved(cli);
            free(ctx.resp_body);
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR,
                        ctx.net_err[0] != '\0' ? ctx.net_err : "HTTP connection closed without response");
            return CLI_E_NET;
        }

        if (ctx.http_status == 401 && ctx.resp_sig_ok && ctx.clock_calibrated && attempt == 0) {
            free(ctx.resp_body);
            continue;
        }

        if (!ctx.resp_sig_ok &&
            ctx.http_status != 401 && ctx.http_status != 426) {
            free(ctx.resp_body);
            set_cli_err(err, OPSLET_ERR_UNAUTHORIZED, "invalid HTTP response signature");
            return CLI_E_AUTH;
        }

        *out_status = ctx.http_status;
        *out_body = ctx.resp_body;
        *out_len = ctx.resp_len;
        return CLI_OK;
    }

    set_cli_err(err, OPSLET_ERR_UNAUTHORIZED,
                "unauthorized (HTTP 401; check token and encrypt mode)");
    return CLI_E_AUTH;
}

int parse_rpc_envelope_result(const char *body, size_t body_len, int http_status,
                                     opslet_envelope_t *out_env, cli_err_t *err) {
    opslet_envelope_t env;
    int prc;

    if (http_status == 426) {
        set_cli_err(err, OPSLET_ERR_NOT_SUPPORTED, "HTTP endpoint requires WebSocket upgrade (426)");
        return CLI_INTERNAL_FALLBACK_WS;
    }
    if (http_status == 401) {
        set_cli_err(err, OPSLET_ERR_UNAUTHORIZED,
                "unauthorized (HTTP 401; check token and encrypt mode)");
        return CLI_E_AUTH;
    }

    if (body == NULL || body_len == 0u) {
        char msg[128];
        opslet_snprintf(msg, sizeof(msg), "empty HTTP response (status %d)", http_status);
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, msg);
        return CLI_E_PROTO;
    }

    prc = opslet_envelope_parse(body, body_len, &env);
    if (prc != OPSLET_OK) {
        char msg[128];
        opslet_snprintf(msg, sizeof(msg), "invalid JSON envelope in response (HTTP %d)", http_status);
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, msg);
        return CLI_E_PROTO;
    }

    if (env.has_err) {
        int ec = env.err_code != 0 ? env.err_code : OPSLET_ERR_INTERNAL_ERROR;
        set_cli_err(err, ec, env.err_msg[0] != '\0' ? env.err_msg : opslet_err_name(ec));
        opslet_envelope_free(&env);
        return (ec == OPSLET_ERR_UNAUTHORIZED) ? CLI_E_AUTH : CLI_E_RPC;
    }

    if (http_status != 0 && (http_status < 200 || http_status >= 300)) {
        char msg[128];
        opslet_snprintf(msg, sizeof(msg), "unexpected HTTP status %d", http_status);
        opslet_envelope_free(&env);
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, msg);
        return CLI_E_RPC;
    }

    *out_env = env;
    return CLI_OK;
}

int http_rpc_call(cli_client_t *cli, const char *op, const char *data_json,
                         uint32_t timeout_ms, bool allow_sigint_cancel,
                         opslet_envelope_t *out_env, cli_err_t *err) {
    char url[640];
    char req_id[32];
    size_t rlen = 0u;
    char *req_str;
    int status = 0;
    char *body = NULL;
    size_t body_len = 0u;
    int rc;

    opslet_snprintf(url, sizeof(url), "%s/v1/rpc", cli->http_base);
    next_req_id(cli, req_id, sizeof(req_id));
    req_str = opslet_envelope_build_req(req_id, op, (int64_t) pal_wall_time_ms(), data_json, &rlen);
    if (req_str == NULL) {
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        return CLI_E_PROTO;
    }

    rc = http_do_simple(cli, "POST", url, "application/json", req_str, rlen,
                        timeout_ms, allow_sigint_cancel, &status, &body, &body_len, err);
    free(req_str);
    if (rc != CLI_OK) {
        return rc;
    }

    rc = parse_rpc_envelope_result(body, body_len, status, out_env, err);
    free(body);
    if (rc == CLI_OK) {
        cli->http_confirmed = true;
    }
    return rc;
}

void parse_http_file_err(const char *body, size_t body_len,
                                int *io_code, char *io_msg, size_t msg_cap) {
    const char *err_obj = NULL;
    size_t err_len = 0u;
    char emsg[256];

    if (body == NULL || body_len == 0u) {
        return;
    }

    if (opslet_json_get_obj(body, body_len, "err", &err_obj, &err_len) == OPSLET_OK) {
        int ecode = 0;
        if (opslet_json_get_int(err_obj, err_len, "code", &ecode) == OPSLET_OK && ecode != 0) {
            *io_code = ecode;
        }
        emsg[0] = '\0';
        if (opslet_json_get_str(err_obj, err_len, "msg", emsg, sizeof(emsg)) == OPSLET_OK &&
            emsg[0] != '\0') {
            opslet_snprintf(io_msg, msg_cap, "%s", emsg);
        }
        return;
    }

    emsg[0] = '\0';
    if (opslet_json_get_str(body, body_len, "msg", emsg, sizeof(emsg)) == OPSLET_OK &&
        emsg[0] != '\0') {
        opslet_snprintf(io_msg, msg_cap, "%s", emsg);
    }
}

