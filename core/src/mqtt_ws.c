/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/mqtt_ws.h"

#include "opslet/dns.h"
#include "opslet/ws_io.h"

#include <string.h>

#define OPSLET_MQTT_MAX_REM_LEN 268435455u
#define OPSLET_MQTT_WS_RX_SHRINK_THRESHOLD 65536u

bool opslet_mqtt_url_is_ws(const char *url) {
    if (url == NULL) {
        return false;
    }
    return strncmp(url, "ws://", 5) == 0 || strncmp(url, "wss://", 6) == 0;
}

static size_t mqtt_fixed_hdr_len(size_t rem_len) {
    return 1u + ((rem_len < 128u) ? 1u
                 : (rem_len < 16384u) ? 2u
                 : (rem_len < 2097152u) ? 3u
                 : 4u);
}

static int mqtt_finish_send(struct mg_connection *c, size_t old_len,
                            size_t expected_mqtt_len) {
    if (c->send.len != old_len + expected_mqtt_len) {
        c->send.len = old_len;
        c->is_closing = 1;
        return -1;
    }
    if (c->is_websocket) {
        size_t expected_wire = opslet_ws_expected_wire_len(c, expected_mqtt_len);
        if (old_len > SIZE_MAX - expected_wire) {
            c->send.len = old_len;
            c->is_closing = 1;
            return -1;
        }
        (void) mg_ws_wrap(c, expected_mqtt_len, WEBSOCKET_OP_BINARY);
        if (c->is_closing || c->send.len != old_len + expected_wire) {
            c->send.len = old_len;
            c->is_closing = 1;
            return -1;
        }
    }
    return 0;
}

static int mqtt_ws_send_ack_pkt(struct mg_connection *c, uint8_t cmd,
                                uint8_t flags, uint16_t pid) {
    uint8_t pkt[4];
    pkt[0] = (uint8_t) ((cmd << 4) | (flags & 0x0fu));
    pkt[1] = 2u;
    pkt[2] = (uint8_t) ((pid >> 8) & 0xffu);
    pkt[3] = (uint8_t) (pid & 0xffu);
    return opslet_ws_send_checked(c, pkt, sizeof(pkt), WEBSOCKET_OP_BINARY);
}

struct mg_connection *opslet_mqtt_connect(struct mg_mgr *mgr,
                                          const char *connect_url,
                                          const char *orig_url,
                                          const struct mg_mqtt_opts *opts,
                                          mg_event_handler_t fn,
                                          void *fn_data) {
    if (mgr == NULL || connect_url == NULL || connect_url[0] == '\0') {
        return NULL;
    }
    if (!opslet_mqtt_url_is_ws(connect_url)) {
        return mg_mqtt_connect(mgr, connect_url, opts, fn, fn_data);
    }
    {
        char orig_host[300];
        const char *host_override = NULL;
        if (orig_url != NULL && orig_url[0] != '\0' &&
            opslet_url_host_header(orig_url, orig_host, sizeof(orig_host)) == 0) {
            host_override = orig_host;
        }
        return opslet_ws_connect(mgr, connect_url, host_override, fn, fn_data,
                                 "Sec-WebSocket-Protocol: mqtt\r\n");
    }
}

int opslet_mqtt_login(struct mg_connection *c, const struct mg_mqtt_opts *opts) {
    struct mg_mqtt_opts empty;
    const struct mg_mqtt_opts *eff;
    size_t cid_len;
    size_t rem_len;
    size_t expected;
    size_t old_len;

    if (c == NULL || c->is_closing || c->is_draining) {
        return -1;
    }
    memset(&empty, 0, sizeof(empty));
    eff = (opts != NULL) ? opts : &empty;
    if (eff->version == 5u) {
        return -1;
    }
    if ((eff->client_id.len > 0u && eff->client_id.buf == NULL) ||
        (eff->user.len > 0u && eff->user.buf == NULL) ||
        (eff->pass.len > 0u && eff->pass.buf == NULL) ||
        (eff->topic.len > 0u && eff->topic.buf == NULL) ||
        (eff->message.len > 0u && eff->message.buf == NULL)) {
        return -1;
    }

    /* Mongoose 7.16 mg_mqtt_login() calls mg_random_str(buf, 20) for empty
     * client_id, which writes 19 chars + NUL. */
    cid_len = (eff->client_id.len > 0u) ? eff->client_id.len : 19u;
    if (cid_len > 65535u || eff->user.len > 65535u || eff->pass.len > 65535u ||
        eff->topic.len > 65535u || eff->message.len > 65535u) {
        return -1;
    }
    rem_len = 12u + cid_len;
    if (eff->user.len > 0u) {
        rem_len += 2u + eff->user.len;
    }
    if (eff->pass.len > 0u) {
        rem_len += 2u + eff->pass.len;
    }
    if (eff->topic.len > 0u) {
        rem_len += 4u + eff->topic.len + eff->message.len;
    }
    if (rem_len > OPSLET_MQTT_MAX_REM_LEN) {
        return -1;
    }
    expected = mqtt_fixed_hdr_len(rem_len) + rem_len;
    old_len = c->send.len;
    if (old_len > SIZE_MAX - expected ||
        (c->is_websocket && old_len > SIZE_MAX - expected - 14u)) {
        c->is_closing = 1;
        return -1;
    }

    mg_mqtt_login(c, eff);
    return mqtt_finish_send(c, old_len, expected);
}

int opslet_mqtt_pub(struct mg_connection *c, const struct mg_mqtt_opts *opts,
                    uint16_t *out_pid) {
    size_t rem_len;
    size_t expected;
    size_t old_len;
    uint16_t pid;

    if (out_pid != NULL) {
        *out_pid = 0u;
    }
    if (c == NULL || c->is_closing || c->is_draining || c->is_mqtt5 || opts == NULL ||
        opts->topic.buf == NULL || opts->topic.len == 0u || opts->topic.len > 65535u ||
        (opts->message.len > 0u && opts->message.buf == NULL)) {
        return -1;
    }
    rem_len = 2u + opts->topic.len + ((opts->qos > 0u) ? 2u : 0u);
    if (opts->message.len > OPSLET_MQTT_MAX_REM_LEN - rem_len) {
        return -1;
    }
    rem_len += opts->message.len;
    expected = mqtt_fixed_hdr_len(rem_len) + rem_len;
    old_len = c->send.len;
    if (old_len > SIZE_MAX - expected ||
        (c->is_websocket && old_len > SIZE_MAX - expected - 14u)) {
        c->is_closing = 1;
        return -1;
    }

    pid = mg_mqtt_pub(c, opts);
    if (mqtt_finish_send(c, old_len, expected) != 0) {
        return -1;
    }
    if (out_pid != NULL) {
        *out_pid = pid;
    }
    return 0;
}

int opslet_mqtt_sub(struct mg_connection *c, const struct mg_mqtt_opts *opts,
                    uint16_t *out_pid) {
    size_t rem_len;
    size_t expected;
    size_t old_len;

    if (out_pid != NULL) {
        *out_pid = 0u;
    }
    if (c == NULL || c->is_closing || c->is_draining || c->is_mqtt5 || opts == NULL ||
        opts->topic.buf == NULL || opts->topic.len == 0u || opts->topic.len > 65535u) {
        return -1;
    }
    rem_len = 5u + opts->topic.len;
    expected = mqtt_fixed_hdr_len(rem_len) + rem_len;
    old_len = c->send.len;
    if (old_len > SIZE_MAX - expected ||
        (c->is_websocket && old_len > SIZE_MAX - expected - 14u)) {
        c->is_closing = 1;
        return -1;
    }

    mg_mqtt_sub(c, opts);
    if (mqtt_finish_send(c, old_len, expected) != 0) {
        return -1;
    }
    if (out_pid != NULL) {
        *out_pid = c->mgr->mqtt_id;
    }
    return 0;
}

int opslet_mqtt_ping(struct mg_connection *c) {
    static const uint8_t kPingReq[2] = { (uint8_t) (MQTT_CMD_PINGREQ << 4), 0u };
    size_t old_len;

    if (c == NULL || c->is_closing || c->is_draining) {
        return -1;
    }
    if (c->is_websocket) {
        return opslet_ws_send_checked(c, kPingReq, sizeof(kPingReq), WEBSOCKET_OP_BINARY);
    }
    old_len = c->send.len;
    if (old_len > SIZE_MAX - 2u) {
        c->is_closing = 1;
        return -1;
    }
    mg_mqtt_ping(c);
    return mqtt_finish_send(c, old_len, 2u);
}

int opslet_mqtt_disconnect(struct mg_connection *c) {
    static const uint8_t kDisconnect[2] = { (uint8_t) (MQTT_CMD_DISCONNECT << 4), 0u };
    size_t old_len;

    if (c == NULL || c->is_closing || c->is_draining || c->is_mqtt5) {
        return -1;
    }
    if (c->is_websocket) {
        return opslet_ws_send_checked(c, kDisconnect, sizeof(kDisconnect), WEBSOCKET_OP_BINARY);
    }
    old_len = c->send.len;
    if (old_len > SIZE_MAX - 2u) {
        c->is_closing = 1;
        return -1;
    }
    mg_mqtt_disconnect(c, NULL);
    return mqtt_finish_send(c, old_len, 2u);
}

static bool mqtt_ws_rx_append(struct mg_iobuf *rx, const char *data, size_t len) {
    size_t need;

    if (len == 0u) {
        return true;
    }
    if (data == NULL || len > MG_MAX_RECV_SIZE || rx->len > MG_MAX_RECV_SIZE - len) {
        return false;
    }
    need = rx->len + len;
    if (need > rx->size) {
        size_t new_cap = (rx->size > 0u) ? rx->size : (size_t) MG_IO_SIZE;
        while (new_cap < need) {
            if (new_cap >= MG_MAX_RECV_SIZE / 2u) {
                new_cap = MG_MAX_RECV_SIZE;
                break;
            }
            new_cap *= 2u;
        }
        if (new_cap > MG_MAX_RECV_SIZE) {
            new_cap = MG_MAX_RECV_SIZE;
        }
        if (!mg_iobuf_resize(rx, new_cap)) {
            return false;
        }
    }
    memcpy(rx->buf + rx->len, data, len);
    rx->len += len;
    return true;
}

void opslet_mqtt_ws_process_msg(struct mg_connection *c, struct mg_iobuf *rx,
                                const struct mg_ws_message *wm) {
    uint8_t op;

    if (c == NULL || c->is_closing || c->is_draining || rx == NULL) {
        return;
    }
    if (wm == NULL || wm->data.len > MG_MAX_RECV_SIZE ||
        (wm->data.len > 0u && wm->data.buf == NULL)) {
        mg_error(c, "MQTT over WebSocket frame size limit exceeded");
        return;
    }
    op = (uint8_t) (wm->flags & 0x0fu);
    if (op != (uint8_t) WEBSOCKET_OP_BINARY) {
        mg_error(c, "MQTT over WebSocket requires binary frames");
        return;
    }
    if (wm->data.len > 0u) {
        if (wm->data.len > MG_MAX_RECV_SIZE || rx->len > MG_MAX_RECV_SIZE - wm->data.len) {
            mg_error(c, "MQTT over WebSocket rx buffer limit exceeded");
            return;
        }
        if (!mqtt_ws_rx_append(rx, wm->data.buf, wm->data.len)) {
            mg_error(c, "MQTT over WebSocket rx OOM");
            return;
        }
    }

    for (;;) {
        uint8_t version = c->is_mqtt5 ? 5u : 4u;
        struct mg_mqtt_message mm;
        size_t pkt_len;
        int rc;

        if (c->is_closing || c->is_draining || rx->len == 0u) {
            break;
        }
        rc = mg_mqtt_parse(rx->buf, rx->len, version, &mm);
        if (rc == MQTT_MALFORMED) {
            mg_error(c, "MQTT malformed message");
            break;
        }
        if (rc != MQTT_OK) {
            break;
        }

        pkt_len = mm.dgram.len;
        switch (mm.cmd) {
            case MQTT_CMD_CONNACK:
                mg_call(c, MG_EV_MQTT_OPEN, &mm.ack);
                if (mm.ack != 0u) {
                    c->is_closing = 1;
                }
                break;
            case MQTT_CMD_PUBLISH:
                if (mm.qos == 3u) {
                    mg_error(c, "MQTT invalid QoS 3");
                    break;
                }
                if (mm.qos > 0u) {
                    uint8_t ack_cmd = (mm.qos == 2u) ? (uint8_t) MQTT_CMD_PUBREC
                                                     : (uint8_t) MQTT_CMD_PUBACK;
                    if (mqtt_ws_send_ack_pkt(c, ack_cmd, 0u, mm.id) != 0) {
                        c->is_closing = 1;
                        break;
                    }
                }
                mg_call(c, MG_EV_MQTT_MSG, &mm);
                break;
            case MQTT_CMD_PUBREC:
                if (mqtt_ws_send_ack_pkt(c, (uint8_t) MQTT_CMD_PUBREL, 2u, mm.id) != 0) {
                    c->is_closing = 1;
                    break;
                }
                break;
            case MQTT_CMD_PUBREL:
                if (mqtt_ws_send_ack_pkt(c, (uint8_t) MQTT_CMD_PUBCOMP, 0u, mm.id) != 0) {
                    c->is_closing = 1;
                    break;
                }
                break;
            default:
                break;
        }

        if (!c->is_closing && !c->is_draining) {
            mg_call(c, MG_EV_MQTT_CMD, &mm);
        }
        if (pkt_len == 0u || pkt_len > rx->len) {
            c->is_closing = 1;
            break;
        }
        mg_iobuf_del(rx, 0u, pkt_len);
        if (c->is_closing || c->is_draining) {
            break;
        }
    }

    if (rx->len == 0u && rx->size > OPSLET_MQTT_WS_RX_SHRINK_THRESHOLD) {
        mg_iobuf_free(rx);
    }
}

void opslet_mqtt_ws_process_ctl(struct mg_connection *c,
                                const struct mg_ws_message *wm) {
    uint8_t op;
    bool is_final;
    bool is_ctrl;

    if (c == NULL || c->is_closing || c->is_draining || wm == NULL) {
        return;
    }
    op = (uint8_t) (wm->flags & 0x0fu);
    is_final = (wm->flags & 0x80u) != 0u;
    is_ctrl = (op & 0x08u) != 0u;
    if (op == (uint8_t) WEBSOCKET_OP_CONTINUE && c->pfn_data == NULL) {
        mg_error(c, "unexpected WS continuation frame");
        return;
    }
    if (is_ctrl && (!is_final || wm->data.len > 125u)) {
        mg_error(c, "invalid WS control frame");
        return;
    }
}

void opslet_mqtt_ws_rx_reset(struct mg_iobuf *rx) {
    if (rx != NULL) {
        mg_iobuf_free(rx);
    }
}
