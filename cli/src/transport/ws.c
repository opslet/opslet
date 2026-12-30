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
#include "opslet/ws_io.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Persistent WebSocket transport helpers
 * ========================================================================= */

static int parse_http_status_from_buf(const uint8_t *buf, size_t len) {
    if (buf == NULL || len < 12u || memcmp(buf, "HTTP/", 5) != 0) {
        return 0;
    }
    if (isdigit(buf[9]) && isdigit(buf[10]) && isdigit(buf[11])) {
        return (buf[9] - '0') * 100 + (buf[10] - '0') * 10 + (buf[11] - '0');
    }
    return 0;
}

static void cli_ws_send_auth_init(cli_client_t *cli) {
    uint8_t pkt[OPSLET_SEC_OVERHEAD + OPSLET_SEC_NONCE_SIZE + 1u];
    size_t pkt_len = 0u;

    if (cli->ws_conn == NULL || cli->ws_conn->is_closing) {
        return;
    }
    if (opslet_sec_session_build_init(&cli->ws_sec,
                                      cli->token, strlen(cli->token),
                                      "ws-dir:c2a", 10u,
                                      "", 0u,
                                      pal_time_ms(),
                                      pkt, sizeof(pkt), &pkt_len) != 0) {
        cli->ws_conn->is_closing = 1;
        return;
    }
    (void) opslet_ws_send_checked(cli->ws_conn, pkt, pkt_len, WEBSOCKET_OP_BINARY);
}

/* Persistent WebSocket event handler: runs TLS + 2-step AUTH_INIT/AUTH_RESP
 * handshake (plus mid-session rekey promotion ping) and delivers unwrapped
 * control/binary messages to cli->ws_msg_cb. */
static void ws_ev_handler(struct mg_connection *c, int ev, void *ev_data) {
    cli_client_t *cli = (cli_client_t *) c->fn_data;
    if (cli == NULL) {
        return;
    }

    if (ev == MG_EV_CONNECT) {
        if (mg_url_is_ssl(cli->ws_url)) {
            cli_tls_init_conn(cli, c, cli->ws_url);
            if (c->is_closing) {
                return;
            }
        }
    } else if (ev == MG_EV_WS_OPEN) {
        if (c != cli->ws_conn) {
            return;
        }
        cli->ws_upgraded = true;
        cli->ws_handshake_status = 101;
        opslet_sec_session_reset(&cli->ws_sec);
        cli->ws_sec_ready = false;
        cli_ws_send_auth_init(cli);
    } else if (ev == MG_EV_WS_MSG) {
        const struct mg_ws_message *wm = (const struct mg_ws_message *) ev_data;
        if (c != cli->ws_conn || c->is_closing || c->is_draining) {
            return;
        }
        if (wm == NULL || wm->data.len > MG_MAX_RECV_SIZE ||
            (wm->data.len > 0u && wm->data.buf == NULL) ||
            (wm->flags & 0x0Fu) != WEBSOCKET_OP_BINARY) {
            if (!cli->ws_sec_ready) {
                cli->ws_handshake_status = 401;
            }
            c->is_closing = 1;
            return;
        }
        {
            const uint8_t *pkt = (const uint8_t *) wm->data.buf;
            size_t pkt_len = wm->data.len;
            opslet_sec_rec_hdr_t hdr;

            if (pkt_len >= OPSLET_SEC_OVERHEAD &&
                pkt[0] == OPSLET_SEC_MAGIC0 && pkt[1] == OPSLET_SEC_MAGIC1 &&
                pkt[2] != opslet_sec_session_expected_ver_alg(&cli->ws_sec)) {
                if (!cli->ws_sec_ready) {
                    cli->ws_handshake_status = 401;
                }
                opslet_snprintf(cli->ws_last_err, sizeof(cli->ws_last_err),
                         "protocol mode mismatch (encrypt=%s)", cli->encrypt ? "true" : "false");
                c->is_closing = 1;
                return;
            }
            if (!opslet_sec_rec_peek(pkt, pkt_len, &hdr, NULL, NULL)) {
                if (!cli->ws_sec_ready) {
                    cli->ws_handshake_status = 401;
                    c->is_closing = 1;
                }
                return;
            }
            if (hdr.flags == (uint8_t) OPSLET_SEC_REC_AUTH_RESP && cli->ws_sec.hs_in_flight) {
                bool was_ready = cli->ws_sec_ready;
                if (opslet_sec_session_handle_resp_at(
                        &cli->ws_sec,
                        cli->token, strlen(cli->token),
                        "ws-dir:a2c", 10u,
                        "ws-dir", 6u,
                        pal_time_ms(),
                        pkt, pkt_len) != 0) {
                    cli->ws_handshake_status = 401;
                    c->is_closing = 1;
                    return;
                }
                cli->ws_sec_ready = true;
                cli->ws_open = true;
                cli->ws_handshake_done = true;
                if (was_ready) {
                    /* Promote responder's pending rekey slot immediately with seq=1 frame */
                    char ping_id[32];
                    size_t plen = 0u;
                    char *ping_json;
                    opslet_snprintf(ping_id, sizeof(ping_id), "rk-%llu",
                             (unsigned long long) (++cli->next_req_id));
                    ping_json = opslet_envelope_build_req(ping_id, "sys.ping",
                                                          (int64_t) pal_wall_time_ms(),
                                                          "{}", &plen);
                    if (ping_json != NULL) {
                        (void) opslet_ws_send_sec_ctrl(c, &cli->ws_sec, "ws-dir:c2a", 10u,
                                                       ping_json, plen, NULL);
                        free(ping_json);
                    }
                }
                return;
            }
            if (cli->ws_sec_ready) {
                uint8_t rec_type = 0u;
                const uint8_t *payload = NULL;
                size_t payload_len = 0u;
                uint8_t stack_pt[2048];
                uint8_t *pt_buf = NULL;
                size_t pt_cap = 0u;
                size_t pt_wipe_len = 0u;
                opslet_sec_unwrap_rc_t urc;

                if (cli->ws_sec.encrypt && pkt_len > OPSLET_SEC_OVERHEAD) {
                    size_t need = pkt_len - OPSLET_SEC_OVERHEAD;
                    if (need <= sizeof(stack_pt)) {
                        pt_buf = stack_pt;
                        pt_cap = sizeof(stack_pt);
                    } else {
                        pt_buf = (uint8_t *) malloc(need);
                        if (pt_buf == NULL) {
                            return;
                        }
                        pt_cap = need;
                    }
                    pt_wipe_len = need;
                }
                urc = opslet_sec_session_unwrap_data_ex(
                    &cli->ws_sec,
                    "ws-dir:a2c", 10u,
                    pal_time_ms(), pkt, pkt_len,
                    &rec_type, pt_buf, pt_cap,
                    &payload, &payload_len, NULL);
                if (urc == OPSLET_SEC_UNWRAP_VER_MISMATCH) {
                    c->is_closing = 1;
                } else if (urc == OPSLET_SEC_UNWRAP_OK) {
                    if (cli->ws_msg_cb != NULL) {
                        struct mg_ws_message unwrapped;
                        memset(&unwrapped, 0, sizeof(unwrapped));
                        unwrapped.data = mg_str_n((const char *) payload, payload_len);
                        unwrapped.flags = (rec_type == (uint8_t) OPSLET_SEC_REC_DATA_CTRL)
                                              ? WEBSOCKET_OP_TEXT
                                              : WEBSOCKET_OP_BINARY;
                        cli->ws_msg_cb(cli, &unwrapped, cli->ws_cb_ctx);
                    }
                }
                if (pt_buf != NULL) {
                    opslet_sec_wipe(pt_buf, pt_wipe_len);
                    if (pt_buf != stack_pt) {
                        free(pt_buf);
                    }
                }
            }
        }
    } else if (ev == MG_EV_WS_CTL) {
        const struct mg_ws_message *wm = (const struct mg_ws_message *) ev_data;
        if (c != cli->ws_conn || c->is_closing || c->is_draining) {
            return;
        }
        if (wm != NULL) {
            uint8_t op = (uint8_t) (wm->flags & 0x0Fu);
            bool is_final = (wm->flags & 0x80u) != 0u;
            bool is_ctrl = (op & 0x08u) != 0u;
            if ((op == WEBSOCKET_OP_CONTINUE && c->pfn_data == NULL) ||
                (is_ctrl && (!is_final || wm->data.len > 125u))) {
                if (!cli->ws_sec_ready) {
                    cli->ws_handshake_status = 401;
                }
                c->is_closing = 1;
                return;
            }
            if (op == WEBSOCKET_OP_CLOSE && wm->data.len >= 2u && wm->data.buf != NULL) {
                uint16_t code = (uint16_t) (((uint16_t) (uint8_t) wm->data.buf[0] << 8) |
                                            (uint16_t) (uint8_t) wm->data.buf[1]);
                if (code == 4401u) {
                    cli->ws_handshake_status = 401;
                }
            }
        }
    } else if (ev == MG_EV_ERROR) {
        if (cli->ws_conn != NULL && c != cli->ws_conn) {
            return;
        }
        if (!cli->ws_open && cli->ws_handshake_status == 0) {
            int st = parse_http_status_from_buf(c->recv.buf, c->recv.len);
            if (st > 0) {
                cli->ws_handshake_status = st;
            }
        }
        if (ev_data != NULL) {
            opslet_snprintf(cli->ws_last_err, sizeof(cli->ws_last_err), "%s", (const char *) ev_data);
        }
    } else if (ev == MG_EV_CLOSE) {
        if (c == cli->ws_conn) {
            cli->ws_conn = NULL;
            cli->ws_open = false;
            cli->ws_sec_ready = false;
            cli->ws_handshake_done = true;
            cli->ws_closed_flag = true;
            opslet_sec_session_reset(&cli->ws_sec);
        }
    }
}

/* Lazily establish and authenticate the persistent WebSocket connection,
 * returning CLI_INTERNAL_FALLBACK_HTTP when --proto auto hits a non-WS agent. */
int ws_ensure_connected_ex(cli_client_t *cli, uint32_t timeout_ms,
                           bool allow_sigint_cancel, cli_err_t *err) {
    uint64_t eff_timeout_ms;
    uint64_t deadline;
    int rrc;

    if (cli->proto == CLI_PROTO_MQTT) {
        return mqtt_ensure_connected_ex(cli, timeout_ms, allow_sigint_cancel, err);
    }
    if (cli->ws_conn != NULL && cli->ws_open && !cli->ws_conn->is_closing) {
        return CLI_OK;
    }

    if (cli->ws_conn != NULL) {
        struct mg_connection *old_c = cli->ws_conn;
        cli->ws_conn = NULL;
        old_c->fn_data = NULL;
        old_c->is_closing = 1;
        mg_mgr_poll(&cli->mgr, 1);
    }

    eff_timeout_ms = (uint64_t) (timeout_ms > 0u ? timeout_ms : 15000u);
    deadline = pal_time_ms() + eff_timeout_ms;

    rrc = cli_ensure_host_resolved(cli, (uint32_t) eff_timeout_ms, allow_sigint_cancel, err);
    if (rrc != CLI_OK) {
        return rrc;
    }

    cli->ws_open = false;
    cli->ws_upgraded = false;
    cli->ws_handshake_done = false;
    cli->ws_handshake_status = 0;
    cli->ws_closed_flag = false;
    cli->ws_last_err[0] = '\0';

    {
        char orig_host[300];
        const char *host_override = NULL;
        if (opslet_url_host_header(cli->ws_url, orig_host, sizeof(orig_host)) == 0) {
            host_override = orig_host;
        }
        cli->ws_conn = opslet_ws_connect(&cli->mgr, cli->connect_ws_url, host_override,
                                         ws_ev_handler, cli, NULL);
    }
    if (cli->ws_conn == NULL) {
        cli_invalidate_host_resolved(cli);
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to initiate WebSocket connection");
        return CLI_E_NET;
    }

    while (!cli->ws_handshake_done) {
        if (allow_sigint_cancel && cli_sigint_pending()) {
            if (cli->ws_conn != NULL) {
                struct mg_connection *old_c = cli->ws_conn;
                cli->ws_conn = NULL;
                old_c->fn_data = NULL;
                old_c->is_closing = 1;
                mg_mgr_poll(&cli->mgr, 1);
            }
            set_cli_err(err, OPSLET_ERR_TIMEOUT, "interrupted");
            return CLI_E_INTERRUPTED;
        }
        if (pal_time_ms() >= deadline) {
            if (cli->ws_conn != NULL) {
                struct mg_connection *old_c = cli->ws_conn;
                cli->ws_conn = NULL;
                old_c->fn_data = NULL;
                old_c->is_closing = 1;
                mg_mgr_poll(&cli->mgr, 1);
            }
            cli_invalidate_host_resolved(cli);
            set_cli_err(err, OPSLET_ERR_TIMEOUT, "WebSocket connect timeout");
            return CLI_E_TIMEOUT;
        }
        mg_mgr_poll(&cli->mgr, 20);
    }

    if (cli->ws_open) {
        return CLI_OK;
    }

    if (cli->ws_handshake_status == 401) {
        if (cli->ws_upgraded || cli->proto == CLI_PROTO_WS) {
            set_cli_err(err, OPSLET_ERR_UNAUTHORIZED,
                        cli->ws_last_err[0] != '\0'
                            ? cli->ws_last_err
                            : "unauthorized (check token and encrypt mode)");
            return CLI_E_AUTH;
        }
        set_cli_err(err, OPSLET_ERR_NOT_SUPPORTED,
                    "WebSocket endpoint rejected upgrade before auth (HTTP 401)");
        return CLI_INTERNAL_FALLBACK_HTTP;
    }
    if (cli->ws_handshake_status == 404 || cli->ws_handshake_status == 400 ||
        cli->ws_handshake_status == 405 || cli->ws_handshake_status == 501) {
        char msg[128];
        opslet_snprintf(msg, sizeof(msg), "WebSocket endpoint unavailable (HTTP %d)",
                 cli->ws_handshake_status);
        set_cli_err(err, OPSLET_ERR_NOT_SUPPORTED, msg);
        return CLI_INTERNAL_FALLBACK_HTTP;
    }
    if (cli->ws_handshake_status > 0) {
        char msg[128];
        opslet_snprintf(msg, sizeof(msg), "WebSocket upgrade rejected (HTTP %d)",
                 cli->ws_handshake_status);
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, msg);
        return CLI_E_NET;
    }
    cli_invalidate_host_resolved(cli);
    set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR,
                cli->ws_last_err[0] != '\0' ? cli->ws_last_err : "WebSocket connection failed");
    return CLI_E_NET;
}

int ws_ensure_connected(cli_client_t *cli, uint32_t timeout_ms, cli_err_t *err) {
    return ws_ensure_connected_ex(cli, timeout_ms, true, err);
}

int ws_send_text(cli_client_t *cli, const char *s, size_t len) {
    bool need_rekey = false;
    int rc;
    if (cli->proto == CLI_PROTO_MQTT) {
        return mqtt_send_ctrl(cli, s, len);
    }
    if (cli->ws_conn == NULL || !cli->ws_open || cli->ws_conn->is_closing || !cli->ws_sec_ready) {
        return -1;
    }
    rc = opslet_ws_send_sec_ctrl(cli->ws_conn, &cli->ws_sec,
                                 "ws-dir:c2a", 10u,
                                 s, len, &need_rekey);
    if (rc == 0 && need_rekey) {
        cli_sec_expire_rekey(&cli->ws_sec, cli->ws_sec_ready, pal_time_ms());
        if (!cli->ws_sec.hs_in_flight) {
            cli_ws_send_auth_init(cli);
        }
    }
    return rc;
}

int ws_send_binary_frame(cli_client_t *cli, const opslet_frame_hdr_t *hdr,
                         const void *payload) {
    bool need_rekey = false;
    int rc;
    if (cli->proto == CLI_PROTO_MQTT) {
        return mqtt_send_frame(cli, hdr, payload);
    }
    if (cli->ws_conn == NULL || !cli->ws_open || cli->ws_conn->is_closing || !cli->ws_sec_ready) {
        return -1;
    }
    rc = opslet_ws_send_sec_frame(cli->ws_conn, &cli->ws_sec,
                                  "ws-dir:c2a", 10u,
                                  hdr, payload, &need_rekey);
    if (rc == 0 && need_rekey) {
        cli_sec_expire_rekey(&cli->ws_sec, cli->ws_sec_ready, pal_time_ms());
        if (!cli->ws_sec.hs_in_flight) {
            cli_ws_send_auth_init(cli);
        }
    }
    return rc;
}

/* =========================================================================
 * WS RPC wait helper
 * ========================================================================= */

typedef struct {
    const char        *req_id;
    bool               got_resp;
    opslet_envelope_t  resp_env;
} ws_rpc_wait_t;

static void ws_rpc_msg_cb(cli_client_t *cli, const struct mg_ws_message *wm, void *ctx) {
    ws_rpc_wait_t *w = (ws_rpc_wait_t *) ctx;
    opslet_envelope_t env;
    (void) cli;

    if (wm == NULL || (wm->flags & 0x0Fu) != WEBSOCKET_OP_TEXT || w->got_resp) {
        return;
    }
    if (opslet_envelope_parse(wm->data.buf, wm->data.len, &env) != OPSLET_OK) {
        return;
    }
    if (strcmp(env.type, "resp") == 0 && strcmp(env.id, w->req_id) == 0) {
        w->resp_env = env;
        w->got_resp = true;
    } else {
        opslet_envelope_free(&env);
    }
}

static bool cli_rpc_is_idempotent(const char *op) {
    if (op == NULL) {
        return false;
    }
    return strcmp(op, "sys.info") == 0 ||
           strcmp(op, "sys.ping") == 0 ||
           strcmp(op, "exec.status") == 0 ||
           strcmp(op, "exec.log") == 0;
}

int ws_rpc_call(cli_client_t *cli, const char *op, const char *data_json,
                       uint32_t timeout_ms, bool allow_sigint_cancel,
                       opslet_envelope_t *out_env, cli_err_t *err) {
    char req_id[32];
    size_t rlen = 0u;
    char *req_str;
    ws_rpc_wait_t w;
    uint64_t eff_timeout_ms;
    uint64_t overall_deadline;
    int rc;
    int attempt;
    int max_attempts = (cli->proto == CLI_PROTO_MQTT) ? 2 : 1;
    bool idempotent = cli_rpc_is_idempotent(op);

    eff_timeout_ms = (uint64_t) (timeout_ms > 0u
                                     ? timeout_ms
                                     : (cli->timeout_ms > 0u ? cli->timeout_ms : 15000u));
    overall_deadline = pal_time_ms() + eff_timeout_ms;

    for (attempt = 0; attempt < max_attempts; attempt++) {
        bool retry = false;
        uint64_t now_ms = pal_time_ms();
        uint64_t rem64;
        uint32_t rem_ms;

        if (now_ms >= overall_deadline) {
            set_cli_err(err, OPSLET_ERR_TIMEOUT, "request timed out");
            return CLI_E_TIMEOUT;
        }
        rem64 = overall_deadline - now_ms;
        rem_ms = (rem64 > (uint64_t) UINT32_MAX) ? UINT32_MAX : (uint32_t) rem64;
        if (rem_ms == 0u) {
            rem_ms = 1u;
        }

        rc = ws_ensure_connected_ex(cli, rem_ms, allow_sigint_cancel, err);
        if (rc != CLI_OK) {
            return rc;
        }

        next_req_id(cli, req_id, sizeof(req_id));
        req_str = opslet_envelope_build_req(req_id, op, (int64_t) pal_wall_time_ms(),
                                            data_json, &rlen);
        if (req_str == NULL) {
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
            return CLI_E_PROTO;
        }

        memset(&w, 0, sizeof(w));
        w.req_id = req_id;
        cli->ws_msg_cb = ws_rpc_msg_cb;
        cli->ws_cb_ctx = &w;
        cli_stream_clear_closed(cli);

        if (ws_send_text(cli, req_str, rlen) != 0) {
            cli->ws_msg_cb = NULL;
            cli->ws_cb_ctx = NULL;
            free(req_str);
            if (cli->proto == CLI_PROTO_MQTT && attempt + 1 < max_attempts) {
                /* Local publish failure (send buffer rolled back before wire flush):
                 * tear down the broken connection before retrying. */
                mqtt_abort_connection(cli);
                continue;
            }
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to send request");
            return CLI_E_NET;
        }
        free(req_str);

        while (!w.got_resp) {
            if (cli->proto == CLI_PROTO_MQTT && cli->mqtt_auth_reset_flag) {
                /* Verified AUTH_RESET proves the agent dropped the request without
                 * executing it; safe to re-handshake and resend even for mutations. */
                retry = true;
                break;
            }
            if (cli_stream_closed(cli)) {
                if (cli->proto == CLI_PROTO_MQTT && idempotent && attempt + 1 < max_attempts) {
                    retry = true;
                    break;
                }
                cli->ws_msg_cb = NULL;
                cli->ws_cb_ctx = NULL;
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR,
                            cli->proto == CLI_PROTO_MQTT ? "MQTT connection closed"
                                                         : "WebSocket connection closed");
                return CLI_E_NET;
            }
            if (allow_sigint_cancel && cli_sigint_pending()) {
                cli->ws_msg_cb = NULL;
                cli->ws_cb_ctx = NULL;
                set_cli_err(err, OPSLET_ERR_TIMEOUT, "interrupted");
                return CLI_E_INTERRUPTED;
            }
            if (pal_time_ms() >= overall_deadline) {
                cli->ws_msg_cb = NULL;
                cli->ws_cb_ctx = NULL;
                set_cli_err(err, OPSLET_ERR_TIMEOUT, "request timed out");
                return CLI_E_TIMEOUT;
            }
            cli_poll_events(cli, 20);
        }

        cli->ws_msg_cb = NULL;
        cli->ws_cb_ctx = NULL;

        if (w.got_resp) {
            if (w.resp_env.has_err) {
                int ec = w.resp_env.err_code != 0 ? w.resp_env.err_code : OPSLET_ERR_INTERNAL_ERROR;
                set_cli_err(err, ec,
                            w.resp_env.err_msg[0] != '\0' ? w.resp_env.err_msg : opslet_err_name(ec));
                opslet_envelope_free(&w.resp_env);
                return (ec == OPSLET_ERR_UNAUTHORIZED) ? CLI_E_AUTH : CLI_E_RPC;
            }
            *out_env = w.resp_env;
            return CLI_OK;
        }

        if (retry && attempt + 1 < max_attempts) {
            continue;
        }
        if (cli->proto == CLI_PROTO_MQTT && cli->mqtt_auth_reset_flag) {
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "MQTT session reset");
        } else {
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR,
                        cli->proto == CLI_PROTO_MQTT ? "MQTT connection closed"
                                                     : "WebSocket connection closed");
        }
        return CLI_E_NET;
    }

    set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "transport retry exhausted");
    return CLI_E_NET;
}

