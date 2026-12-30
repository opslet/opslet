/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "dispatcher.h"
#include "opslet/config_defs.h"
#include "opslet/log.h"
#include "opslet/pal.h"
#include "opslet/protocol.h"
#include "opslet/sec.h"
#include "transport/http_ingress.h"
#include "transport/transport_mgr.h"
#include "transport/ws_common.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WS_SRV_MAX_CONNS              32u
#define WS_SRV_MAX_UNAUTH_CONNS       16u
#define WS_SRV_MAX_UNAUTH_RECV_BUF    4096u
#define WS_ONLY_MAX_RAW_CONNS         64u
#define WS_ONLY_MAX_HDR_BUF           65536u
#define WS_ONLY_HDR_TIMEOUT_MS        10000ULL
#define WS_ONLY_DRAIN_TIMEOUT_MS      15000ULL
#define WS_SRV_CTL_SEND_HIGH_WATER    (256u * 1024u)
#define WS_SRV_CLOSE_DRAIN_TIMEOUT_MS 1000ULL
#define WS_SRV_HEARTBEAT_MS           30000ULL
#define WS_SRV_PONG_TIMEOUT_MS        15000ULL
#define WS_DIR_AAD_RX                 "ws-dir:c2a"
#define WS_DIR_AAD_TX                 "ws-dir:a2c"
#define WS_DIR_CHAN_ID                "ws-dir"

typedef struct {
    uint64_t accept_ms;
    uint64_t last_active_ms;
    uint64_t req_expected_cl;
    uint8_t  counted;
    uint8_t  req_hdr_done;
    uint8_t  req_has_cl;
    uint8_t  req_has_te;
    uint8_t  req_is_chunked;
} ws_only_conn_meta_t;

_Static_assert(sizeof(ws_only_conn_meta_t) <= MG_DATA_SIZE,
               "ws_only_conn_meta_t must fit in struct mg_connection::data");

typedef struct {
    bool                  in_use;
    unsigned long         mg_id;
    struct mg_connection *conn;
    transport_channel_t   ch;
    bool                  sec_authed;
    bool                  closing_sent;
    bool                  ping_pending;
    uint64_t              upgrade_ms;
    uint64_t              closing_ms;
    uint64_t              last_rx_ms;
    uint64_t              ping_sent_ms;
    opslet_sec_session_t  sec;
} ws_srv_slot_t;

typedef struct {
    struct mg_mgr         *mgr;
    struct mg_connection  *listener;
    const opslet_config_t *cfg;
    uint32_t               raw_conns;
    bool                   draining;
    bool                   shutting_down;
    ws_srv_slot_t          slots[WS_SRV_MAX_CONNS];
} ws_server_state_t;

static ws_server_state_t g_wss;

static ws_srv_slot_t *find_slot_by_mg_id(unsigned long mg_id) {
    size_t i;
    for (i = 0; i < WS_SRV_MAX_CONNS; i++) {
        if (g_wss.slots[i].in_use && g_wss.slots[i].mg_id == mg_id) {
            return &g_wss.slots[i];
        }
    }
    return NULL;
}

static size_t count_unauth_ws_slots(void) {
    size_t i;
    size_t n = 0u;
    for (i = 0u; i < WS_SRV_MAX_CONNS; i++) {
        if (g_wss.slots[i].in_use && !g_wss.slots[i].sec_authed) {
            n++;
        }
    }
    return n;
}

static ws_srv_slot_t *alloc_ws_slot(void) {
    size_t i;
    for (i = 0; i < WS_SRV_MAX_CONNS; i++) {
        if (!g_wss.slots[i].in_use) {
            return &g_wss.slots[i];
        }
    }
    return NULL;
}

static int ws_srv_send_ctrl(transport_channel_t *ch, const char *json_str, size_t len) {
    ws_srv_slot_t *slot = (ws_srv_slot_t *) ch->impl;
    if (slot == NULL || !slot->in_use || slot->closing_sent || !slot->sec_authed) {
        return -1;
    }
    return opslet_ws_send_sec_ctrl(slot->conn, &slot->sec,
                                   WS_DIR_AAD_TX, strlen(WS_DIR_AAD_TX),
                                   json_str, len, NULL);
}

static int ws_srv_send_frame(transport_channel_t *ch, const opslet_frame_hdr_t *hdr,
                             const void *payload) {
    ws_srv_slot_t *slot = (ws_srv_slot_t *) ch->impl;
    if (slot == NULL || !slot->in_use || slot->closing_sent || !slot->sec_authed) {
        return -1;
    }
    return opslet_ws_send_sec_frame(slot->conn, &slot->sec,
                                    WS_DIR_AAD_TX, strlen(WS_DIR_AAD_TX),
                                    hdr, payload, NULL);
}

static bool ws_srv_can_write(transport_channel_t *ch) {
    ws_srv_slot_t *slot = (ws_srv_slot_t *) ch->impl;
    if (slot == NULL || !slot->in_use || slot->closing_sent) {
        return false;
    }
    return ws_common_can_write(slot->conn);
}

/* Upgrade an HTTP request to WebSocket. Channel registration is deferred until
 * the peer completes the binary AUTH_INIT handshake; unauthenticated links are
 * closed with WS code 4401 on timeout. */
void ws_server_handle_upgrade(struct mg_connection *c, struct mg_http_message *hm) {
    struct mg_str *wskey;
    struct mg_str *upgrade;
    ws_srv_slot_t *slot;

    if (c == NULL || hm == NULL ||
        c->is_websocket || c->is_draining || c->is_closing ||
        find_slot_by_mg_id(c->id) != NULL) {
        return;
    }

    if (c->recv.buf != NULL && hm->message.buf != NULL &&
        (const unsigned char *) hm->message.buf >= c->recv.buf) {
        size_t msg_ofs = (size_t) ((const unsigned char *) hm->message.buf - c->recv.buf);
        if (msg_ofs <= c->recv.len && hm->message.len <= c->recv.len - msg_ofs) {
            size_t msg_end = msg_ofs + hm->message.len;
            if (msg_end < c->recv.len) {
                http_ingress_reply_close(c, 400, NULL, "Bad Request\n");
                return;
            }
        }
    }

    if (mg_strcasecmp(hm->proto, mg_str("HTTP/1.1")) != 0) {
        http_ingress_reply_close(c, 400, NULL, "Bad Request\n");
        return;
    }

    if (mg_strcasecmp(hm->method, mg_str("GET")) != 0) {
        http_ingress_reply_close(c, 426, "Upgrade: websocket\r\n",
                                 "WebSocket upgrade required\n");
        return;
    }

    upgrade = mg_http_get_header(hm, "Upgrade");
    wskey = mg_http_get_header(hm, "Sec-WebSocket-Key");
    if (wskey == NULL || upgrade == NULL || mg_strcasecmp(*upgrade, mg_str("websocket")) != 0) {
        http_ingress_reply_close(c, 426, "Upgrade: websocket\r\n",
                                 "WebSocket upgrade required\n");
        return;
    }

    if (count_unauth_ws_slots() >= WS_SRV_MAX_UNAUTH_CONNS) {
        OPSLET_LOGW("ws-srv", "unauthenticated connection limit reached conn=%llu max=%u",
                    (unsigned long long) c->id, (unsigned) WS_SRV_MAX_UNAUTH_CONNS);
        http_ingress_reply_close(c, 503, NULL,
                                 "too many unauthenticated websocket connections\n");
        return;
    }

    slot = alloc_ws_slot();
    if (slot == NULL) {
        OPSLET_LOGW("ws-srv", "session slot limit reached conn=%llu max=%u",
                    (unsigned long long) c->id, (unsigned) WS_SRV_MAX_CONNS);
        http_ingress_reply_close(c, 503, NULL, "too many websocket connections\n");
        return;
    }

    memset(slot, 0, sizeof(*slot));
    slot->in_use = true;
    slot->mg_id = c->id;
    slot->conn = c;
    slot->upgrade_ms = pal_time_ms();
    slot->ch.kind = TRANSPORT_CH_WS_SRV;
    slot->ch.can_stream = true;
    slot->ch.default_stream = true;
    slot->ch.use_http_xfer = false;
    slot->ch.impl = slot;
    slot->ch.send_ctrl = ws_srv_send_ctrl;
    slot->ch.send_frame = ws_srv_send_frame;
    slot->ch.can_write = ws_srv_can_write;

    {
        const opslet_config_t *cfg = dispatcher_config();
        opslet_sec_session_init_ex(&slot->sec, true, cfg != NULL && cfg->encrypt);
    }
    slot->sec_authed = false;

    mg_ws_upgrade(c, hm, NULL);
    c->recv.len = 0u;
}

static void ws_srv_fail_auth(ws_srv_slot_t *slot) {
    if (!slot->closing_sent) {
        slot->closing_sent = true;
        slot->closing_ms = pal_time_ms();
        OPSLET_LOGW("ws-srv", "handshake auth failed conn=%llu code=4401",
                    slot->conn != NULL ? (unsigned long long) slot->conn->id : 0ULL);
        ws_common_send_close(slot->conn, 4401u);
    }
}

/* Process WebSocket frames on server connections: handles initial AUTH_INIT,
 * mid-session rekey AUTH_INIT (staged pending until first data record), and
 * authenticated DATA_CTRL / DATA_FRAME dispatch. */
void ws_server_handle_event(struct mg_connection *c, int ev, void *ev_data) {
    ws_srv_slot_t *slot = find_slot_by_mg_id(c->id);
    if (slot == NULL) {
        return;
    }

    if (g_wss.shutting_down && ev != MG_EV_CLOSE) {
        return;
    }

    if (ev == MG_EV_READ) {
        if (slot->closing_sent || c->is_draining) {
            c->pfn = NULL;
            c->pfn_data = NULL;
            c->recv.len = 0u;
            return;
        }
        if (!slot->sec_authed && c->recv.len > WS_SRV_MAX_UNAUTH_RECV_BUF) {
            OPSLET_LOGW("ws-srv", "unauth recv buffer limit exceeded conn=%llu len=%lu max=%u",
                        (unsigned long long) c->id,
                        (unsigned long) c->recv.len,
                        (unsigned) WS_SRV_MAX_UNAUTH_RECV_BUF);
            c->pfn = NULL;
            c->pfn_data = NULL;
            c->recv.len = 0u;
            c->is_closing = 1;
        }
        return;
    }

    if (ev == MG_EV_WS_MSG) {
        const struct mg_ws_message *wm = (const struct mg_ws_message *) ev_data;
        if (c->is_closing || c->is_draining || slot->closing_sent || g_wss.draining) {
            return;
        }
        if (wm == NULL || wm->data.len > MG_MAX_RECV_SIZE ||
            (wm->data.len > 0u && wm->data.buf == NULL)) {
            OPSLET_LOGW("ws-srv", "ws frame size limit exceeded conn=%llu len=%llu max=%llu",
                        (unsigned long long) c->id,
                        wm != NULL ? (unsigned long long) wm->data.len : 0ULL,
                        (unsigned long long) MG_MAX_RECV_SIZE);
            c->is_closing = 1;
            return;
        }
        if ((wm->flags & 0x0Fu) != WEBSOCKET_OP_BINARY) {
            ws_srv_fail_auth(slot);
            return;
        }
        {
            const opslet_config_t *cfg = dispatcher_config();
            const uint8_t *pkt = (const uint8_t *) wm->data.buf;
            size_t pkt_len = wm->data.len;
            opslet_sec_rec_hdr_t hdr;
            uint64_t now_ms = pal_time_ms();

            if (cfg == NULL) {
                if (!slot->sec_authed) {
                    ws_srv_fail_auth(slot);
                }
                return;
            }
            if (pkt_len >= OPSLET_SEC_OVERHEAD &&
                pkt[0] == OPSLET_SEC_MAGIC0 && pkt[1] == OPSLET_SEC_MAGIC1 &&
                pkt[2] != opslet_sec_session_expected_ver_alg(&slot->sec)) {
                OPSLET_LOGW("ws-srv", "protocol mode mismatch conn=%llu got=0x%02x expected=0x%02x",
                            (unsigned long long) c->id, (unsigned) pkt[2],
                            (unsigned) opslet_sec_session_expected_ver_alg(&slot->sec));
                ws_srv_fail_auth(slot);
                return;
            }
            if (!opslet_sec_rec_peek(pkt, pkt_len, &hdr, NULL, NULL)) {
                if (!slot->sec_authed) {
                    ws_srv_fail_auth(slot);
                }
                return;
            }

            if (!slot->sec_authed) {
                uint8_t resp_pkt[OPSLET_SEC_OVERHEAD + OPSLET_SEC_NONCE_SIZE * 2u];
                size_t resp_len = 0u;
                if (hdr.flags != (uint8_t) OPSLET_SEC_REC_AUTH_INIT ||
                    opslet_sec_session_handle_init(
                        &slot->sec,
                        cfg->token, strlen(cfg->token),
                        WS_DIR_AAD_RX, strlen(WS_DIR_AAD_RX),
                        WS_DIR_AAD_TX, strlen(WS_DIR_AAD_TX),
                        WS_DIR_CHAN_ID, strlen(WS_DIR_CHAN_ID),
                        NULL, true, now_ms,
                        pkt, pkt_len,
                        NULL, 0u,
                        resp_pkt, sizeof(resp_pkt), &resp_len) != 0) {
                    ws_srv_fail_auth(slot);
                    return;
                }
                if (transport_mgr_register_channel(&slot->ch) == 0u) {
                    ws_srv_fail_auth(slot);
                    return;
                }
                slot->sec_authed = true;
                slot->last_rx_ms = now_ms;
                slot->ping_pending = false;
                slot->ping_sent_ms = 0ULL;
                OPSLET_LOGI("ws-srv", "session authenticated conn=%llu channel=%llu",
                            (unsigned long long) c->id, (unsigned long long) slot->ch.id);
                (void) opslet_ws_send_checked(c, resp_pkt, resp_len, WEBSOCKET_OP_BINARY);
                return;
            }

            if (hdr.flags == (uint8_t) OPSLET_SEC_REC_AUTH_INIT) {
                uint8_t resp_pkt[OPSLET_SEC_OVERHEAD + OPSLET_SEC_NONCE_SIZE * 2u];
                size_t resp_len = 0u;
                if (opslet_sec_session_handle_init(
                        &slot->sec,
                        cfg->token, strlen(cfg->token),
                        WS_DIR_AAD_RX, strlen(WS_DIR_AAD_RX),
                        WS_DIR_AAD_TX, strlen(WS_DIR_AAD_TX),
                        WS_DIR_CHAN_ID, strlen(WS_DIR_CHAN_ID),
                        NULL, false, now_ms,
                        pkt, pkt_len,
                        NULL, 0u,
                        resp_pkt, sizeof(resp_pkt), &resp_len) == 0) {
                    slot->last_rx_ms = now_ms;
                    slot->ping_pending = false;
                    (void) opslet_ws_send_checked(c, resp_pkt, resp_len, WEBSOCKET_OP_BINARY);
                }
                return;
            }

            {
                uint8_t rec_type = 0u;
                const uint8_t *payload = NULL;
                size_t payload_len = 0u;
                uint8_t stack_pt[2048];
                uint8_t *pt_buf = NULL;
                size_t pt_cap = 0u;
                opslet_sec_unwrap_rc_t urc;

                if (slot->sec.encrypt && pkt_len > OPSLET_SEC_OVERHEAD) {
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
                }
                urc = opslet_sec_session_unwrap_data_ex(
                    &slot->sec,
                    WS_DIR_AAD_RX, strlen(WS_DIR_AAD_RX),
                    now_ms, pkt, pkt_len,
                    &rec_type, pt_buf, pt_cap,
                    &payload, &payload_len, NULL);
                if (urc == OPSLET_SEC_UNWRAP_VER_MISMATCH) {
                    ws_srv_fail_auth(slot);
                } else if (urc == OPSLET_SEC_UNWRAP_OK) {
                    slot->last_rx_ms = now_ms;
                    slot->ping_pending = false;
                    if (rec_type == (uint8_t) OPSLET_SEC_REC_DATA_CTRL) {
                        dispatcher_handle_ctrl(slot->ch.id, (const char *) payload, payload_len);
                    } else if (rec_type == (uint8_t) OPSLET_SEC_REC_DATA_FRAME) {
                        dispatcher_handle_frame(slot->ch.id, payload, payload_len);
                    }
                }
                if (pt_buf != NULL && pt_buf != stack_pt) {
                    free(pt_buf);
                }
            }
        }
    } else if (ev == MG_EV_WS_CTL) {
        const struct mg_ws_message *wm = (const struct mg_ws_message *) ev_data;
        if (c->is_closing || c->is_draining || slot->closing_sent) {
            return;
        }
        if (wm != NULL) {
            uint8_t op = (uint8_t) (wm->flags & 0x0Fu);
            bool is_final = (wm->flags & 0x80u) != 0u;
            bool is_ctrl = (op & 0x08u) != 0u;
            if (is_ctrl && (!is_final || wm->data.len > 125u)) {
                OPSLET_LOGW("ws-srv", "invalid ws control frame conn=%llu op=%u fin=%u len=%llu",
                            (unsigned long long) c->id, (unsigned) op,
                            is_final ? 1u : 0u, (unsigned long long) wm->data.len);
                c->is_closing = 1;
                return;
            }
            if (op == WEBSOCKET_OP_PING || op == WEBSOCKET_OP_CLOSE) {
                size_t high_water = slot->sec_authed
                                        ? (WS_SEND_HIGH_WATER + 131072u)
                                        : WS_SRV_CTL_SEND_HIGH_WATER;
                if (c->send.len > high_water) {
                    c->is_closing = 1;
                    return;
                }
            }
            if (op == WEBSOCKET_OP_CLOSE) {
                if (!slot->closing_sent) {
                    slot->closing_sent = true;
                    slot->closing_ms = pal_time_ms();
                }
            } else if (slot->sec_authed) {
                if (op == WEBSOCKET_OP_PONG) {
                    slot->last_rx_ms = pal_time_ms();
                    slot->ping_pending = false;
                } else if (op == WEBSOCKET_OP_PING) {
                    slot->last_rx_ms = pal_time_ms();
                }
            }
        }
    } else if (ev == MG_EV_CLOSE) {
        uint64_t ch_id = slot->ch.id;
        slot->conn = NULL;
        slot->sec_authed = false;
        slot->closing_sent = true;
        opslet_sec_session_reset(&slot->sec);
        if (ch_id != 0u) {
            OPSLET_LOGI("ws-srv", "session closed channel=%llu", (unsigned long long) ch_id);
            transport_mgr_unregister_channel(ch_id, true);
        }
        memset(slot, 0, sizeof(*slot));
    }
}

static void ws_only_meta_to_req(const ws_only_conn_meta_t *meta, http_ingress_req_t *req) {
    memset(req, 0, sizeof(*req));
    req->hdr_done = (meta->req_hdr_done != 0u);
    req->has_cl = (meta->req_has_cl != 0u);
    req->has_te = (meta->req_has_te != 0u);
    req->is_chunked = (meta->req_is_chunked != 0u);
    req->expected_cl = meta->req_expected_cl;
}

static void ws_only_req_to_meta(const http_ingress_req_t *req, ws_only_conn_meta_t *meta) {
    meta->req_hdr_done = req->hdr_done ? 1u : 0u;
    meta->req_has_cl = req->has_cl ? 1u : 0u;
    meta->req_has_te = req->has_te ? 1u : 0u;
    meta->req_is_chunked = req->is_chunked ? 1u : 0u;
    meta->req_expected_cl = req->expected_cl;
}

static http_ingress_policy_t ws_only_ingress_policy(void) {
    http_ingress_policy_t policy;
    policy.ws_only = true;
    policy.draining = g_wss.draining;
    policy.allow_file_put = false;
    policy.allow_cors = false;
    policy.max_body_size = 0u;
    return policy;
}

static void ws_only_ev_handler(struct mg_connection *c, int ev, void *ev_data) {
    ws_only_conn_meta_t meta;

    if (c->is_listening) {
        return;
    }
    if (g_wss.shutting_down && ev != MG_EV_CLOSE) {
        c->is_closing = 1;
        return;
    }
    if (ev == MG_EV_ACCEPT) {
        if (g_wss.draining || g_wss.raw_conns >= WS_ONLY_MAX_RAW_CONNS) {
            c->is_closing = 1;
            return;
        }
        memset(&meta, 0, sizeof(meta));
        meta.accept_ms = pal_time_ms();
        meta.last_active_ms = meta.accept_ms;
        meta.counted = 1u;
        memcpy(c->data, &meta, sizeof(meta));
        g_wss.raw_conns++;
        if (g_wss.cfg != NULL && mg_url_is_ssl(g_wss.cfg->listen_addr)) {
            if (transport_tls_init_conn(c, g_wss.cfg->listen_addr, true) != 0 || c->is_closing) {
                c->is_closing = 1;
                return;
            }
        }
    } else if (ev == MG_EV_READ || ev == MG_EV_WRITE) {
        if (!c->is_websocket) {
            if (ev == MG_EV_READ && (c->is_draining || c->is_closing)) {
                c->recv.len = 0u;
                return;
            }
            memcpy(&meta, c->data, sizeof(meta));
            if (meta.counted != 0u) {
                meta.last_active_ms = pal_time_ms();
                memcpy(c->data, &meta, sizeof(meta));
            }
            if (ev == MG_EV_READ) {
                if (c->recv.len > WS_ONLY_MAX_HDR_BUF) {
                    http_ingress_reply_close(c, 413, NULL, "Payload Too Large\n");
                    return;
                }
            }
        } else if (ev == MG_EV_READ) {
            ws_server_handle_event(c, ev, ev_data);
        }
    } else if (ev == MG_EV_HTTP_HDRS) {
        struct mg_http_message *hm = (struct mg_http_message *) ev_data;
        http_ingress_policy_t policy = ws_only_ingress_policy();
        http_ingress_req_t req;
        http_ingress_action_t act;

        memcpy(&meta, c->data, sizeof(meta));
        ws_only_meta_to_req(&meta, &req);
        act = http_ingress_on_hdrs(c, hm, &policy, &req, NULL);
        ws_only_req_to_meta(&req, &meta);
        memcpy(c->data, &meta, sizeof(meta));
        if (act != HTTP_INGRESS_PASS) {
            return;
        }
    } else if (ev == MG_EV_HTTP_MSG) {
        struct mg_http_message *hm = (struct mg_http_message *) ev_data;
        http_ingress_policy_t policy = ws_only_ingress_policy();
        http_ingress_req_t req;
        http_ingress_action_t act;

        memcpy(&meta, c->data, sizeof(meta));
        ws_only_meta_to_req(&meta, &req);
        act = http_ingress_on_msg(c, hm, &policy, &req);
        ws_only_req_to_meta(&req, &meta);
        memcpy(c->data, &meta, sizeof(meta));
        if (act != HTTP_INGRESS_PASS) {
            return;
        }
        if (mg_strcmp(hm->uri, mg_str("/v1/ws")) == 0) {
            ws_server_handle_upgrade(c, hm);
        } else {
            http_ingress_reply_close(c, 426, "Upgrade: websocket\r\n",
                                     "Upgrade Required\n");
        }
    } else if (ev == MG_EV_POLL) {
        if (!c->is_websocket && !c->is_closing) {
            uint64_t now_ms = pal_time_ms();
            memcpy(&meta, c->data, sizeof(meta));
            if (meta.counted != 0u) {
                if (c->is_draining) {
                    if (now_ms >= meta.last_active_ms &&
                        (now_ms - meta.last_active_ms) >= WS_ONLY_DRAIN_TIMEOUT_MS) {
                        c->is_closing = 1;
                    }
                } else if (now_ms >= meta.accept_ms &&
                           (now_ms - meta.accept_ms) >= WS_ONLY_HDR_TIMEOUT_MS) {
                    c->is_closing = 1;
                }
            }
        }
    } else if (ev == MG_EV_WS_OPEN || ev == MG_EV_WS_MSG || ev == MG_EV_WS_CTL) {
        ws_server_handle_event(c, ev, ev_data);
    } else if (ev == MG_EV_CLOSE) {
        memcpy(&meta, c->data, sizeof(meta));
        if (meta.counted != 0u) {
            if (g_wss.raw_conns > 0u) {
                g_wss.raw_conns--;
            }
            memset(c->data, 0, sizeof(meta));
        }
        ws_server_handle_event(c, ev, ev_data);
    }
}

static int ws_server_init(struct mg_mgr *mgr, const opslet_config_t *cfg) {
    char listen_redacted[320];
    memset(&g_wss, 0, sizeof(g_wss));
    g_wss.mgr = mgr;
    g_wss.cfg = cfg;
    opslet_log_redact_url(cfg->listen_addr, listen_redacted, sizeof(listen_redacted));
    g_wss.listener = mg_http_listen(mgr, cfg->listen_addr, ws_only_ev_handler, NULL);
    if (g_wss.listener == NULL) {
        OPSLET_LOGE("ws-srv", "failed to listen on '%s'", listen_redacted);
        return -1;
    }
    OPSLET_LOGI("ws-srv", "listening on '%s' transport=%s", listen_redacted, "ws");
    return 0;
}

void ws_server_tick_slots(uint64_t now_ms) {
    size_t i;
    for (i = 0; i < WS_SRV_MAX_CONNS; i++) {
        ws_srv_slot_t *slot = &g_wss.slots[i];
        if (!slot->in_use || slot->conn == NULL) {
            continue;
        }
        if (slot->closing_sent) {
            if (now_ms >= slot->closing_ms &&
                (now_ms - slot->closing_ms) >= WS_SRV_CLOSE_DRAIN_TIMEOUT_MS) {
                slot->conn->is_closing = 1;
            }
            continue;
        }
        if (slot->sec_authed) {
            if (g_wss.draining || slot->conn->is_draining || slot->conn->is_closing) {
                continue;
            }
            if (slot->ping_pending) {
                if (now_ms >= slot->ping_sent_ms &&
                    (now_ms - slot->ping_sent_ms) >= WS_SRV_PONG_TIMEOUT_MS) {
                    OPSLET_LOGW("ws-srv", "heartbeat timeout conn=%llu channel=%llu",
                                (unsigned long long) slot->conn->id,
                                (unsigned long long) slot->ch.id);
                    slot->conn->is_closing = 1;
                }
            } else if (now_ms >= slot->last_rx_ms &&
                       (now_ms - slot->last_rx_ms) >= WS_SRV_HEARTBEAT_MS) {
                if (opslet_ws_send_checked(slot->conn, "opslet", 6u, WEBSOCKET_OP_PING) == 0) {
                    slot->ping_pending = true;
                    slot->ping_sent_ms = now_ms;
                }
            }
            continue;
        }
        if (now_ms >= slot->upgrade_ms &&
            (now_ms - slot->upgrade_ms) >= OPSLET_SEC_HANDSHAKE_TIMEOUT_MS) {
            ws_srv_fail_auth(slot);
        }
    }
}

static void ws_server_tick(uint64_t now_ms) {
    ws_server_tick_slots(now_ms);
}

void ws_server_begin_drain_slots(void) {
    g_wss.draining = true;
}

bool ws_server_is_drained_slots(void) {
    size_t i;
    for (i = 0; i < WS_SRV_MAX_CONNS; i++) {
        ws_srv_slot_t *slot = &g_wss.slots[i];
        if (slot->in_use && slot->conn != NULL && !slot->conn->is_closing &&
            slot->conn->send.len > 0u) {
            return false;
        }
    }
    return true;
}

void ws_server_stop_ingress_slots(void) {
    size_t i;
    g_wss.shutting_down = true;
    g_wss.draining = true;
    if (g_wss.listener != NULL) {
        g_wss.listener->is_closing = 1;
        g_wss.listener = NULL;
    }
    for (i = 0; i < WS_SRV_MAX_CONNS; i++) {
        if (g_wss.slots[i].in_use && g_wss.slots[i].conn != NULL) {
            g_wss.slots[i].conn->is_closing = 1;
            g_wss.slots[i].conn->pfn = NULL;
        }
    }
}

void ws_server_cleanup_slots(void) {
    size_t i;
    for (i = 0; i < WS_SRV_MAX_CONNS; i++) {
        ws_srv_slot_t *slot = &g_wss.slots[i];
        if (slot->in_use) {
            uint64_t ch_id = slot->ch.id;
            slot->conn = NULL;
            slot->sec_authed = false;
            slot->closing_sent = true;
            opslet_sec_session_reset(&slot->sec);
            if (ch_id != 0u) {
                transport_mgr_unregister_channel(ch_id, true);
            }
            memset(slot, 0, sizeof(*slot));
        }
    }
    g_wss.cfg = NULL;
    g_wss.mgr = NULL;
    g_wss.listener = NULL;
    g_wss.raw_conns = 0u;
    g_wss.draining = false;
    g_wss.shutting_down = false;
}

static void ws_server_begin_drain(uint64_t reload_ch_id) {
    (void) reload_ch_id;
    ws_server_begin_drain_slots();
    if (g_wss.listener != NULL) {
        g_wss.listener->is_closing = 1;
        g_wss.listener = NULL;
    }
}

static bool ws_server_is_drained(bool *out_is_rev_http) {
    if (out_is_rev_http != NULL) {
        *out_is_rev_http = false;
    }
    return ws_server_is_drained_slots();
}

static void ws_server_stop_ingress(void) {
    struct mg_connection *c;
    ws_server_stop_ingress_slots();
    if (g_wss.mgr != NULL) {
        for (c = g_wss.mgr->conns; c != NULL; c = c->next) {
            if (c->fn == ws_only_ev_handler) {
                c->is_closing = 1;
                c->pfn = NULL;
            }
        }
    }
}

static void ws_server_shutdown(void) {
    ws_server_stop_ingress();
    ws_server_cleanup_slots();
}

const transport_ops_t g_ws_server_ops = {
    ws_server_init,
    ws_server_tick,
    ws_server_shutdown,
    ws_server_begin_drain,
    ws_server_is_drained,
    ws_server_stop_ingress,
};
