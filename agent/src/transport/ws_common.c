/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "transport/ws_common.h"

void ws_common_send_close(struct mg_connection *c, uint16_t code) {
    uint8_t body[2];
    if (c == NULL || c->is_closing) {
        return;
    }
    body[0] = (uint8_t) ((code >> 8) & 0xFFu);
    body[1] = (uint8_t) (code & 0xFFu);
    (void) mg_ws_send(c, (const char *) body, sizeof(body), WEBSOCKET_OP_CLOSE);
    c->is_draining = 1;
}

bool ws_common_can_write(struct mg_connection *c) {
    if (c == NULL || c->is_closing || !c->is_websocket) {
        return false;
    }
    return c->send.len < WS_SEND_HIGH_WATER;
}
