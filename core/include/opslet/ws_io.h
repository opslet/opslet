/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_WS_IO_H
#define OPSLET_WS_IO_H

#include "opslet/mg.h"
#include "opslet/protocol.h"
#include "opslet/sec.h"

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Compute Mongoose WebSocket wire length (frame header + optional 4B client mask + payload). */
size_t opslet_ws_expected_wire_len(const struct mg_connection *c, size_t payload_len);

/* Send a WebSocket frame and verify exact wire length; marks c->is_closing on short send.
 * Returns 0 on success, -1 on error. */
int opslet_ws_send_checked(struct mg_connection *c, const void *data, size_t len, int op);

/* Seal a JSON control message inside a DATA_CTRL security record and transmit as a WS BINARY frame. */
int opslet_ws_send_sec_ctrl(struct mg_connection *c, opslet_sec_session_t *sess,
                            const char *tx_aad, size_t tx_aad_len,
                            const char *json_str, size_t len, bool *out_need_rekey);

/* Encode + seal a binary stream frame inside a DATA_FRAME security record and transmit as WS BINARY. */
int opslet_ws_send_sec_frame(struct mg_connection *c, opslet_sec_session_t *sess,
                             const char *tx_aad, size_t tx_aad_len,
                             const opslet_frame_hdr_t *hdr, const void *payload,
                             bool *out_need_rekey);

#ifdef __cplusplus
}
#endif

#endif /* OPSLET_WS_IO_H */
