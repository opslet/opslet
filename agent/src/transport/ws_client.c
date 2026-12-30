/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "dispatcher.h"
#include "opslet/fmt.h"
#include "opslet/config_defs.h"
#include "opslet/log.h"
#include "opslet/dns.h"
#include "opslet/pal.h"
#include "opslet/protocol.h"
#include "opslet/sec.h"
#include "transport/transport_mgr.h"
#include "transport/ws_common.h"

#include <stdlib.h>
#include <string.h>

#define WS_CLI_HEARTBEAT_MS   25000ULL
#define WS_CLI_PONG_TIMEOUT   10000ULL
#define WS_CLI_CONNECT_TMO_MS 15000ULL
#define WS_CLI_BACKOFF_MIN_MS 1000ULL
#define WS_CLI_BACKOFF_MAX_MS 60000ULL

typedef struct {
    struct mg_mgr         *mgr;
    const opslet_config_t *cfg;
    struct mg_connection  *conn;
    opslet_dns_req_t      *dns_req;
    transport_channel_t    ch;
    bool                   connected;
    bool                   sec_ready;
    opslet_sec_session_t   sec;
    char                   channel_id[160];
    char                   aad_tx[160];
    char                   aad_rx[160];
    uint64_t               hs_start_ms;
    uint64_t               connect_start_ms;
    uint64_t               last_rx_ms;
    uint64_t               ping_sent_ms;
    bool                   ping_pending;
    uint64_t               backoff_ms;
    uint64_t               next_reconnect_ms;
    uint32_t               rng_state;
    bool                   draining;
    bool                   shutting_down;
} ws_client_state_t;

static ws_client_state_t g_wsc;

static void ws_cli_schedule_backoff(uint64_t now_ms) {
    transport_schedule_backoff(now_ms, WS_CLI_BACKOFF_MIN_MS, WS_CLI_BACKOFF_MAX_MS,
                               &g_wsc.backoff_ms, &g_wsc.next_reconnect_ms, &g_wsc.rng_state);
}

/* Reverse-console URL with any userinfo credentials masked. */
static const char *ws_cli_url_redacted(void) {
    static char buf[512];
    opslet_log_redact_url(g_wsc.cfg != NULL ? g_wsc.cfg->console_url : NULL, buf, sizeof(buf));
    return buf;
}

static void ws_cli_send_auth_init(uint64_t now_ms) {
    uint8_t pkt[OPSLET_SEC_OVERHEAD + OPSLET_SEC_NONCE_SIZE + 1u + OPSLET_SEC_MAX_NODE_ID_LEN];
    size_t pkt_len = 0u;

    if (g_wsc.conn == NULL || g_wsc.cfg == NULL) {
        return;
    }
    if (opslet_sec_session_build_init(&g_wsc.sec,
                                      g_wsc.cfg->token, strlen(g_wsc.cfg->token),
                                      g_wsc.aad_tx, strlen(g_wsc.aad_tx),
                                      g_wsc.cfg->node_id, strlen(g_wsc.cfg->node_id),
                                      now_ms, pkt, sizeof(pkt), &pkt_len) != 0) {
        g_wsc.conn->is_closing = 1;
        return;
    }
    g_wsc.hs_start_ms = now_ms;
    (void) opslet_ws_send_checked(g_wsc.conn, pkt, pkt_len, WEBSOCKET_OP_BINARY);
}

static int ws_cli_send_ctrl(transport_channel_t *ch, const char *json_str, size_t len) {
    ws_client_state_t *st = (ch != NULL) ? (ws_client_state_t *) ch->impl : NULL;
    bool need_rekey = false;
    int rc;
    if (st == NULL || !st->connected || st->conn == NULL || !st->sec_ready || ch->id == 0u) {
        return -1;
    }
    rc = opslet_ws_send_sec_ctrl(st->conn, &st->sec,
                                 st->aad_tx, strlen(st->aad_tx),
                                 json_str, len, &need_rekey);
    if (rc == 0 && need_rekey && !st->sec.hs_in_flight) {
        ws_cli_send_auth_init(pal_time_ms());
    }
    return rc;
}

static int ws_cli_send_frame(transport_channel_t *ch, const opslet_frame_hdr_t *hdr,
                             const void *payload) {
    ws_client_state_t *st = (ch != NULL) ? (ws_client_state_t *) ch->impl : NULL;
    bool need_rekey = false;
    int rc;
    if (st == NULL || !st->connected || st->conn == NULL || !st->sec_ready || ch->id == 0u) {
        return -1;
    }
    rc = opslet_ws_send_sec_frame(st->conn, &st->sec,
                                  st->aad_tx, strlen(st->aad_tx),
                                  hdr, payload, &need_rekey);
    if (rc == 0 && need_rekey && !st->sec.hs_in_flight) {
        ws_cli_send_auth_init(pal_time_ms());
    }
    return rc;
}

static bool ws_cli_can_write(transport_channel_t *ch) {
    ws_client_state_t *st = (ch != NULL) ? (ws_client_state_t *) ch->impl : NULL;
    if (st == NULL || !st->connected || st->conn == NULL || !st->sec_ready || ch->id == 0u) {
        return false;
    }
    return ws_common_can_write(st->conn);
}

static int ws_cli_activate_channel_and_hello(bool is_rekey) {
    size_t hlen = 0u;
    char *hello;

    if (g_wsc.ch.id == 0u) {
        memset(&g_wsc.ch, 0, sizeof(g_wsc.ch));
        g_wsc.ch.kind = TRANSPORT_CH_WS_CLI;
        g_wsc.ch.can_stream = true;
        g_wsc.ch.default_stream = true;
        g_wsc.ch.use_http_xfer = false;
        g_wsc.ch.impl = &g_wsc;
        g_wsc.ch.send_ctrl = ws_cli_send_ctrl;
        g_wsc.ch.send_frame = ws_cli_send_frame;
        g_wsc.ch.can_write = ws_cli_can_write;
        if (transport_mgr_register_channel(&g_wsc.ch) == 0u) {
            OPSLET_LOGW("ws-cli", "channel registration failed url=%s",
                        ws_cli_url_redacted());
            return -1;
        }
    }

    g_wsc.sec_ready = true;
    if (!is_rekey) {
        g_wsc.backoff_ms = WS_CLI_BACKOFF_MIN_MS;
        OPSLET_LOGI("ws-cli", "connected url=%s channel=%llu",
                    ws_cli_url_redacted(), (unsigned long long) g_wsc.ch.id);
    } else {
        OPSLET_LOGI("ws-cli", "rekeyed url=%s channel=%llu",
                    ws_cli_url_redacted(), (unsigned long long) g_wsc.ch.id);
    }

    /* Send sys.hello on both initial auth and rekey: on rekey it also serves as
     * the seq=1 DATA_CTRL record that immediately promotes the console's 15s
     * pending rekey slot to active, preventing key desync if the link goes idle. */
    hello = dispatcher_build_hello_event(&hlen);
    if (hello != NULL) {
        (void) ws_cli_send_ctrl(&g_wsc.ch, hello, hlen);
        free(hello);
    }
    return 0;
}

/* Outbound reverse-WebSocket event handler: initializes TLS on connect, runs
 * the 2-step binary AUTH_INIT/AUTH_RESP handshake on open, dispatches
 * unwrapped records, and schedules exponential backoff on close. */
static void ws_cli_ev_handler(struct mg_connection *c, int ev, void *ev_data) {
    if (g_wsc.shutting_down && ev != MG_EV_CLOSE) {
        c->is_closing = 1;
        return;
    }
    if (ev == MG_EV_CONNECT) {
        if (g_wsc.cfg != NULL && mg_url_is_ssl(g_wsc.cfg->console_url)) {
            if (transport_tls_init_conn(c, g_wsc.cfg->console_url, false) != 0 || c->is_closing) {
                c->is_closing = 1;
                return;
            }
        }
    } else if (ev == MG_EV_WS_OPEN) {
        uint64_t now_ms = pal_time_ms();

        g_wsc.connected = true;
        g_wsc.last_rx_ms = now_ms;
        g_wsc.ping_pending = false;

        opslet_sec_session_init_ex(&g_wsc.sec, true, g_wsc.cfg != NULL && g_wsc.cfg->encrypt);
        g_wsc.sec_ready = false;
        ws_cli_send_auth_init(now_ms);
    } else if (ev == MG_EV_WS_MSG) {
        const struct mg_ws_message *wm = (const struct mg_ws_message *) ev_data;
        uint64_t now_ms = pal_time_ms();

        if (c != g_wsc.conn || c->is_closing || c->is_draining || g_wsc.draining) {
            return;
        }
        if (wm == NULL || wm->data.len > MG_MAX_RECV_SIZE ||
            (wm->data.len > 0u && wm->data.buf == NULL) ||
            (wm->flags & 0x0Fu) != WEBSOCKET_OP_BINARY) {
            c->is_closing = 1;
            return;
        }
        {
            const uint8_t *pkt = (const uint8_t *) wm->data.buf;
            size_t pkt_len = wm->data.len;
            opslet_sec_rec_hdr_t hdr;

            if (pkt_len >= OPSLET_SEC_OVERHEAD &&
                pkt[0] == OPSLET_SEC_MAGIC0 && pkt[1] == OPSLET_SEC_MAGIC1 &&
                pkt[2] != opslet_sec_session_expected_ver_alg(&g_wsc.sec)) {
                OPSLET_LOGW("ws-cli", "protocol mode mismatch got=0x%02x expected=0x%02x",
                            (unsigned) pkt[2],
                            (unsigned) opslet_sec_session_expected_ver_alg(&g_wsc.sec));
                c->is_closing = 1;
                return;
            }
            if (!opslet_sec_rec_peek(pkt, pkt_len, &hdr, NULL, NULL)) {
                if (!g_wsc.sec_ready) {
                    c->is_closing = 1;
                }
                return;
            }

            if (hdr.flags == (uint8_t) OPSLET_SEC_REC_AUTH_RESP && g_wsc.sec.hs_in_flight) {
                bool was_ready = g_wsc.sec_ready;
                if (opslet_sec_session_handle_resp_at(
                        &g_wsc.sec,
                        g_wsc.cfg->token, strlen(g_wsc.cfg->token),
                        g_wsc.aad_rx, strlen(g_wsc.aad_rx),
                        g_wsc.channel_id, strlen(g_wsc.channel_id),
                        now_ms,
                        pkt, pkt_len) != 0) {
                    c->is_closing = 1;
                    return;
                }
                g_wsc.last_rx_ms = now_ms;
                g_wsc.ping_pending = false;
                if (ws_cli_activate_channel_and_hello(was_ready) != 0) {
                    g_wsc.sec_ready = false;
                    c->is_closing = 1;
                }
                return;
            }

            if (g_wsc.sec_ready && g_wsc.ch.id != 0u) {
                uint8_t rec_type = 0u;
                const uint8_t *payload = NULL;
                size_t payload_len = 0u;
                uint8_t stack_pt[2048];
                uint8_t *pt_buf = NULL;
                size_t pt_cap = 0u;
                opslet_sec_unwrap_rc_t urc;

                if (g_wsc.sec.encrypt && pkt_len > OPSLET_SEC_OVERHEAD) {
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
                    &g_wsc.sec,
                    g_wsc.aad_rx, strlen(g_wsc.aad_rx),
                    now_ms, pkt, pkt_len,
                    &rec_type, pt_buf, pt_cap,
                    &payload, &payload_len, NULL);
                if (urc == OPSLET_SEC_UNWRAP_VER_MISMATCH) {
                    c->is_closing = 1;
                } else if (urc == OPSLET_SEC_UNWRAP_OK) {
                    g_wsc.last_rx_ms = now_ms;
                    g_wsc.ping_pending = false;
                    if (rec_type == (uint8_t) OPSLET_SEC_REC_DATA_CTRL) {
                        dispatcher_handle_ctrl(g_wsc.ch.id, (const char *) payload, payload_len);
                    } else if (rec_type == (uint8_t) OPSLET_SEC_REC_DATA_FRAME) {
                        dispatcher_handle_frame(g_wsc.ch.id, payload, payload_len);
                    }
                }
                if (pt_buf != NULL && pt_buf != stack_pt) {
                    free(pt_buf);
                }
            }
        }
    } else if (ev == MG_EV_WS_CTL) {
        const struct mg_ws_message *wm = (const struct mg_ws_message *) ev_data;
        if (c != g_wsc.conn || c->is_closing || c->is_draining) {
            return;
        }
        if (wm != NULL) {
            uint8_t op = (uint8_t) (wm->flags & 0x0Fu);
            bool is_final = (wm->flags & 0x80u) != 0u;
            bool is_ctrl = (op & 0x08u) != 0u;
            if (op == WEBSOCKET_OP_CONTINUE && c->pfn_data == NULL) {
                OPSLET_LOGW("ws-cli", "unexpected ws continuation frame url=%s",
                            ws_cli_url_redacted());
                c->is_closing = 1;
                return;
            }
            if (is_ctrl && (!is_final || wm->data.len > 125u)) {
                OPSLET_LOGW("ws-cli", "invalid ws control frame url=%s op=%u fin=%u len=%llu",
                            ws_cli_url_redacted(), (unsigned) op,
                            is_final ? 1u : 0u, (unsigned long long) wm->data.len);
                c->is_closing = 1;
                return;
            }
            if (op == WEBSOCKET_OP_PONG) {
                g_wsc.last_rx_ms = pal_time_ms();
                g_wsc.ping_pending = false;
            } else if (op == WEBSOCKET_OP_PING) {
                g_wsc.last_rx_ms = pal_time_ms();
            }
        }
    } else if (ev == MG_EV_CLOSE) {
        uint64_t now_ms = pal_time_ms();
        if (c != g_wsc.conn) {
            return;
        }
        g_wsc.conn = NULL;
        g_wsc.connected = false;
        g_wsc.sec_ready = false;
        g_wsc.ping_pending = false;
        opslet_sec_session_reset(&g_wsc.sec);
        if (g_wsc.ch.id != 0u) {
            uint64_t old_id = g_wsc.ch.id;
            transport_mgr_unregister_channel(old_id, true);
            g_wsc.ch.id = 0u;
        }
        ws_cli_schedule_backoff(now_ms);
        OPSLET_LOGW("ws-cli", "connection closed url=%s backoff_ms=%llu",
                    ws_cli_url_redacted(), (unsigned long long) g_wsc.backoff_ms);
    }
}

static void ws_cli_open_url(const char *connect_url, const char *orig_host) {
    g_wsc.connect_start_ms = pal_time_ms();
    OPSLET_LOGD("ws-cli", "connecting url=%s", ws_cli_url_redacted());
    g_wsc.conn = opslet_ws_connect(g_wsc.mgr, connect_url, orig_host, ws_cli_ev_handler, NULL,
                                   "X-Node-Id: %s\r\n", g_wsc.cfg->node_id);
    if (g_wsc.conn == NULL) {
        ws_cli_schedule_backoff(pal_time_ms());
        OPSLET_LOGW("ws-cli", "connect failed url=%s backoff_ms=%llu",
                    ws_cli_url_redacted(), (unsigned long long) g_wsc.backoff_ms);
    }
}

static void ws_cli_connect_now(void) {
    struct mg_str host;

    if (g_wsc.mgr == NULL || g_wsc.cfg == NULL || g_wsc.conn != NULL || g_wsc.dns_req != NULL) {
        return;
    }

    host = mg_url_host(g_wsc.cfg->console_url);
    if (g_wsc.cfg->dns_server[0] != '\0' || opslet_dns_host_is_literal(host.buf, host.len)) {
        ws_cli_open_url(g_wsc.cfg->console_url, NULL);
        return;
    }

    g_wsc.dns_req = opslet_dns_start(host.buf, host.len, WS_CLI_CONNECT_TMO_MS);
    if (g_wsc.dns_req == NULL) {
        ws_cli_schedule_backoff(pal_time_ms());
    }
}

static int ws_client_init(struct mg_mgr *mgr, const opslet_config_t *cfg) {
    memset(&g_wsc, 0, sizeof(g_wsc));
    g_wsc.mgr = mgr;
    g_wsc.cfg = cfg;
    g_wsc.backoff_ms = WS_CLI_BACKOFF_MIN_MS;
    g_wsc.rng_state = (uint32_t) (pal_wall_time_ms() ^ 0x9E3779B9u);
    opslet_snprintf(g_wsc.channel_id, sizeof(g_wsc.channel_id), "ws-rev:%s", cfg->node_id);
    opslet_snprintf(g_wsc.aad_tx, sizeof(g_wsc.aad_tx), "ws-rev:a2c:%s", cfg->node_id);
    opslet_snprintf(g_wsc.aad_rx, sizeof(g_wsc.aad_rx), "ws-rev:c2a:%s", cfg->node_id);
    opslet_sec_session_init_ex(&g_wsc.sec, true, cfg->encrypt);
    ws_cli_connect_now();
    return 0;
}

/* Periodic state machine: enforces handshake/connect timeouts, drives WS
 * PING/PONG keepalive, polls async OS DNS lookup, and triggers reconnects. */
static void ws_client_tick(uint64_t now_ms) {
    if (g_wsc.draining || g_wsc.shutting_down) {
        return;
    }
    if (g_wsc.connected && g_wsc.conn != NULL) {
        if (!g_wsc.sec_ready || g_wsc.sec.hs_in_flight) {
            if (now_ms >= g_wsc.hs_start_ms &&
                (now_ms - g_wsc.hs_start_ms) >= OPSLET_SEC_HANDSHAKE_TIMEOUT_MS) {
                OPSLET_LOGW("ws-cli", "auth handshake timeout url=%s", ws_cli_url_redacted());
                g_wsc.conn->is_closing = 1;
                return;
            }
            if (!g_wsc.sec_ready) {
                return;
            }
        }
        if (g_wsc.ping_pending) {
            if (now_ms >= g_wsc.ping_sent_ms &&
                (now_ms - g_wsc.ping_sent_ms) >= WS_CLI_PONG_TIMEOUT) {
                OPSLET_LOGW("ws-cli", "heartbeat timeout url=%s", ws_cli_url_redacted());
                g_wsc.conn->is_closing = 1;
            }
        } else if (now_ms >= g_wsc.last_rx_ms &&
                   (now_ms - g_wsc.last_rx_ms) >= WS_CLI_HEARTBEAT_MS) {
            (void) mg_ws_send(g_wsc.conn, "opslet", 6u, WEBSOCKET_OP_PING);
            g_wsc.ping_pending = true;
            g_wsc.ping_sent_ms = now_ms;
        }
    } else if (g_wsc.conn != NULL) {
        if (now_ms >= g_wsc.connect_start_ms &&
            (now_ms - g_wsc.connect_start_ms) >= WS_CLI_CONNECT_TMO_MS) {
            OPSLET_LOGW("ws-cli", "connect timeout url=%s", ws_cli_url_redacted());
            g_wsc.conn->is_closing = 1;
        }
    } else if (g_wsc.dns_req != NULL) {
        char ip[64];
        char err[128];
        opslet_dns_state_t st = opslet_dns_poll(g_wsc.dns_req, now_ms,
                                                ip, sizeof(ip), err, sizeof(err));
        if (st == OPSLET_DNS_OK) {
            char resolved_url[640];
            char orig_host[300];
            opslet_dns_cancel(g_wsc.dns_req);
            g_wsc.dns_req = NULL;
            OPSLET_LOGD("ws-cli", "dns resolved url=%s ip=%s",
                        ws_cli_url_redacted(), ip);
            if (opslet_url_host_header(g_wsc.cfg->console_url, orig_host, sizeof(orig_host)) == 0 &&
                opslet_url_replace_host(g_wsc.cfg->console_url, ip,
                                        resolved_url, sizeof(resolved_url)) == 0) {
                ws_cli_open_url(resolved_url, orig_host);
            } else {
                ws_cli_schedule_backoff(now_ms);
            }
        } else if (st != OPSLET_DNS_PENDING) {
            opslet_dns_cancel(g_wsc.dns_req);
            g_wsc.dns_req = NULL;
            OPSLET_LOGW("ws-cli", "dns resolution failed url=%s reason=%s",
                        ws_cli_url_redacted(), err[0] != '\0' ? err : "unknown");
            ws_cli_schedule_backoff(now_ms);
        }
    } else if (now_ms >= g_wsc.next_reconnect_ms) {
        ws_cli_connect_now();
    }
}

static void ws_client_begin_drain(uint64_t reload_ch_id) {
    (void) reload_ch_id;
    g_wsc.draining = true;
}

static bool ws_client_is_drained(bool *out_is_rev_http) {
    if (out_is_rev_http != NULL) {
        *out_is_rev_http = false;
    }
    if (g_wsc.conn != NULL && !g_wsc.conn->is_closing && g_wsc.conn->send.len > 0u) {
        return false;
    }
    return true;
}

static void ws_client_stop_ingress(void) {
    g_wsc.shutting_down = true;
    g_wsc.draining = true;
    if (g_wsc.conn != NULL) {
        g_wsc.conn->is_closing = 1;
        g_wsc.conn->pfn = NULL;
    }
}

static void ws_client_shutdown(void) {
    ws_client_stop_ingress();
    if (g_wsc.dns_req != NULL) {
        opslet_dns_cancel(g_wsc.dns_req);
        g_wsc.dns_req = NULL;
    }
    if (g_wsc.ch.id != 0u) {
        transport_mgr_unregister_channel(g_wsc.ch.id, true);
        g_wsc.ch.id = 0u;
    }
    if (g_wsc.conn != NULL) {
        g_wsc.conn->is_closing = 1;
        g_wsc.conn = NULL;
    }
    opslet_sec_session_reset(&g_wsc.sec);
    g_wsc.sec_ready = false;
    g_wsc.connected = false;
}

const transport_ops_t g_ws_client_ops = {
    ws_client_init,
    ws_client_tick,
    ws_client_shutdown,
    ws_client_begin_drain,
    ws_client_is_drained,
    ws_client_stop_ingress,
};
