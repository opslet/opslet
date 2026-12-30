/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/ws_io.h"

#include <stdlib.h>

size_t opslet_ws_expected_wire_len(const struct mg_connection *c, size_t payload_len) {
    size_t hdr_len = (payload_len < 126u) ? 2u : (payload_len < 65536u ? 4u : 10u);
    if (c != NULL && c->is_client) {
        hdr_len += 4u;
    }
    return hdr_len + payload_len;
}

int opslet_ws_send_checked(struct mg_connection *c, const void *data, size_t len, int op) {
    size_t expected;
    if (c == NULL || c->is_closing || !c->is_websocket || (len > 0u && data == NULL)) {
        return -1;
    }
    if (len > SIZE_MAX - 14u) {
        return -1;
    }
    expected = opslet_ws_expected_wire_len(c, len);
    if (mg_ws_send(c, (const char *) data, len, op) != expected) {
        c->is_closing = 1;
        return -1;
    }
    return 0;
}

int opslet_ws_send_sec_ctrl(struct mg_connection *c, opslet_sec_session_t *sess,
                            const char *tx_aad, size_t tx_aad_len,
                            const char *json_str, size_t len, bool *out_need_rekey) {
    uint8_t stack_buf[2048];
    uint8_t *buf = stack_buf;
    size_t cap = sizeof(stack_buf);
    size_t out_len = 0u;
    int rc;

    if (c == NULL || c->is_closing || !c->is_websocket || sess == NULL || json_str == NULL) {
        return -1;
    }
    if (len > SIZE_MAX - OPSLET_SEC_OVERHEAD - 14u) {
        return -1;
    }
    if (len + OPSLET_SEC_OVERHEAD > cap) {
        cap = len + OPSLET_SEC_OVERHEAD;
        buf = (uint8_t *) malloc(cap);
        if (buf == NULL) {
            return -1;
        }
    }
    rc = opslet_sec_session_wrap_data(sess, (uint8_t) OPSLET_SEC_REC_DATA_CTRL,
                                      tx_aad, tx_aad_len,
                                      (const uint8_t *) json_str, len,
                                      buf, cap, &out_len, out_need_rekey);
    if (rc == 0) {
        rc = opslet_ws_send_checked(c, buf, out_len, WEBSOCKET_OP_BINARY);
    }
    if (buf != stack_buf) {
        free(buf);
    }
    return rc;
}

int opslet_ws_send_sec_frame(struct mg_connection *c, opslet_sec_session_t *sess,
                             const char *tx_aad, size_t tx_aad_len,
                             const opslet_frame_hdr_t *hdr, const void *payload,
                             bool *out_need_rekey) {
    size_t inner_len;
    size_t out_cap;
    size_t inner_written = 0u;
    size_t out_len = 0u;
    uint8_t *inner_buf;
    uint8_t *out_buf;
    int rc = -1;

    if (c == NULL || c->is_closing || !c->is_websocket || sess == NULL || hdr == NULL) {
        return -1;
    }
    if (hdr->len > OPSLET_MAX_FRAME_PAYLOAD || (hdr->len > 0u && payload == NULL)) {
        return -1;
    }
    inner_len = OPSLET_FRAME_HDR_SIZE + (size_t) hdr->len;
    out_cap = inner_len + OPSLET_SEC_OVERHEAD;
    inner_buf = (uint8_t *) malloc(inner_len);
    out_buf = (uint8_t *) malloc(out_cap);
    if (inner_buf == NULL || out_buf == NULL) {
        free(inner_buf);
        free(out_buf);
        return -1;
    }
    if (opslet_frame_encode(hdr, payload, inner_buf, inner_len, &inner_written) == OPSLET_OK &&
        opslet_sec_session_wrap_data(sess, (uint8_t) OPSLET_SEC_REC_DATA_FRAME,
                                     tx_aad, tx_aad_len,
                                     inner_buf, inner_written,
                                     out_buf, out_cap, &out_len, out_need_rekey) == 0) {
        rc = opslet_ws_send_checked(c, out_buf, out_len, WEBSOCKET_OP_BINARY);
    }
    if (sess->encrypt) {
        opslet_sec_wipe(inner_buf, inner_len);
    }
    free(inner_buf);
    free(out_buf);
    return rc;
}
