/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_AGENT_DISPATCHER_H
#define OPSLET_AGENT_DISPATCHER_H

#include "config.h"
#include "opslet/protocol.h"
#include "opslet/sec.h"

#include "mongoose.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

int  dispatcher_init(const opslet_config_t *cfg);
void dispatcher_shutdown(void);

const opslet_config_t *dispatcher_config(void);
uint32_t               dispatcher_next_stream_id(void);
void                   dispatcher_next_event_id(char *out_buf, size_t cap);

/* Auth & HTTP bidirectional signing helpers */
opslet_sec_http_rc_t dispatcher_verify_http_req(const struct mg_http_message *hm,
                                                bool check_body,
                                                opslet_sec_http_req_ctx_t *out_ctx);
int dispatcher_sign_http_resp_ex(int http_status,
                                 const opslet_sec_http_req_ctx_t *req_ctx,
                                 const char *body, size_t body_len,
                                 const char *body_sha256_hex,
                                 bool include_server_ts,
                                 const char *preset_resp_nonce_hex,
                                 char out_resp_nonce_hex[33],
                                 char *out_hdrs, size_t out_cap);
int dispatcher_sign_http_resp(int http_status,
                              const opslet_sec_http_req_ctx_t *req_ctx,
                              const char *body, size_t body_len,
                              const char *body_sha256_hex,
                              bool include_server_ts,
                              char *out_hdrs, size_t out_cap);

/* Strict HTTP header framing validator:
 * Rejects filled MG_MAX_HTTP_HEADERS (returns 431), duplicate Content-Length or
 * Transfer-Encoding, CL+TE coexistence, unsupported Transfer-Encoding, or invalid
 * Content-Length (returns 400). Returns 0 when valid. */
int dispatcher_validate_http_headers(const struct mg_http_message *hm,
                                     bool *out_has_cl, uint64_t *out_cl,
                                     bool *out_has_te, bool *out_is_chunked);

/* Strict URL query parameter decoder:
 * Returns 0 on success, -1 if parameter is absent, -2 if malformed/truncated/contains %00 NUL. */
int  dispatcher_get_query_var(const struct mg_str *query, const char *name,
                              char *dst, size_t dst_cap, size_t *out_len);

/* Build JSON payloads for sys.hello / sys.info (caller frees returned string) */
char *dispatcher_build_hello_data(bool include_info_fields, size_t *out_len);
char *dispatcher_build_hello_event(size_t *out_len);

/* Convenience response & event senders */
int dispatcher_send_resp_ok(uint64_t ch_id, const char *req_id, const char *op,
                            const char *data_json);
int dispatcher_send_resp_err(uint64_t ch_id, const char *req_id, const char *op,
                             int err_code, const char *err_msg);
int dispatcher_send_event(uint64_t ch_id, const char *op, const char *data_json);

/* Entry points for transport adapters */
void dispatcher_handle_ctrl(uint64_t ch_id, const char *json, size_t len);
void dispatcher_handle_frame(uint64_t ch_id, const uint8_t *buf, size_t len);

/* Active counts for sys.ping / sys.info / reverse HTTP poll */
uint32_t dispatcher_active_tasks(void);
uint32_t dispatcher_active_xfers(void);

#endif /* OPSLET_AGENT_DISPATCHER_H */
