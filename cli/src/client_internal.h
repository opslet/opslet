/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSCTL_CLIENT_INTERNAL_H
#define OPSCTL_CLIENT_INTERNAL_H

#include "client.h"

#ifdef _WIN32
#include <windows.h>
#endif

#define CLI_INTERNAL_FALLBACK_HTTP (-100)
#define CLI_INTERNAL_FALLBACK_WS   (-101)

#define CLI_HTTP_SEND_HIGH_WATER   262144u
#define CLI_WS_SEND_HIGH_WATER     524288u
#define CLI_WS_STDIN_HIGH_WATER    32768u
#define CLI_FILE_IO_CHUNK          65536u
#define CLI_SYNC_STDIN_MAX         (4u * 1024u * 1024u)
#define CLI_KILL_WAIT_MS           2000ULL

/* Cross-platform non-blocking stdin pump (implemented in stdio.c) */
#ifdef _WIN32
struct cli_win_stdin_state;

typedef struct {
    struct cli_win_stdin_state *st;
    HANDLE                      thread;
    bool                        active;
} cli_stdin_pump_t;
#else
typedef struct {
    bool active;
} cli_stdin_pump_t;
#endif

void cli_stdin_pump_init(cli_stdin_pump_t *p);
int  cli_stdin_pump_start(cli_stdin_pump_t *p, bool enable);
int  cli_stdin_pump_try_read(cli_stdin_pump_t *p, uint8_t *buf, size_t cap);
void cli_stdin_pump_wait(cli_stdin_pump_t *p, uint32_t wait_ms);
void cli_stdin_pump_stop(cli_stdin_pump_t *p);

/* Core client helpers (client.c) */
const char *cli_proto_name(cli_proto_t proto);
const char *cli_target_redacted(const cli_client_t *cli);
void        set_cli_err(cli_err_t *err, int code, const char *msg);
void        next_req_id(cli_client_t *cli, char *out, size_t cap);
int         url_encode(const char *src, char *dst, size_t cap);
void        print_progress(const char *label, uint64_t done, uint64_t total,
                           uint64_t start_ms, bool final_line);
void        cli_tls_init_conn(const cli_client_t *cli, struct mg_connection *c, const char *url);

int  cli_ensure_host_resolved(cli_client_t *cli, uint32_t timeout_ms,
                              bool allow_sigint_cancel, cli_err_t *err);
void cli_invalidate_host_resolved(cli_client_t *cli);
int  cli_build_connect_http_url(const cli_client_t *cli, const char *orig_url,
                                char *out, size_t out_cap);

void        cli_sec_expire_rekey(opslet_sec_session_t *sec, bool sec_ready, uint64_t now_ms);
void        cli_poll_events(cli_client_t *cli, int ms);
bool        cli_stream_closed(const cli_client_t *cli);
void        cli_stream_clear_closed(cli_client_t *cli);
size_t      cli_send_buf_len(const cli_client_t *cli);
const char *cli_stream_proto_name(const cli_client_t *cli);

int cli_task_log_fetch_timeout(cli_client_t *cli, const char *task_id,
                               uint64_t offset, uint32_t limit, uint32_t timeout_ms,
                               bool allow_sigint_cancel,
                               opslet_envelope_t *out_env, cli_err_t *err);

/* MQTT transport (transport/mqtt.c) */
int  cli_mqtt_configure(cli_client_t *cli, const cli_args_t *args, cli_err_t *err);
int  mqtt_send_ctrl(cli_client_t *cli, const char *s, size_t len);
int  mqtt_send_frame(cli_client_t *cli, const opslet_frame_hdr_t *hdr, const void *payload);
void mqtt_poll_tick(cli_client_t *cli);
void mqtt_abort_connection(cli_client_t *cli);
int  mqtt_ensure_connected_ex(cli_client_t *cli, uint32_t timeout_ms,
                              bool allow_sigint_cancel, cli_err_t *err);
int  mqtt_ensure_connected(cli_client_t *cli, uint32_t timeout_ms, cli_err_t *err);

/* WebSocket transport (transport/ws.c) */
int  ws_ensure_connected_ex(cli_client_t *cli, uint32_t timeout_ms,
                            bool allow_sigint_cancel, cli_err_t *err);
int  ws_ensure_connected(cli_client_t *cli, uint32_t timeout_ms, cli_err_t *err);
int  ws_send_text(cli_client_t *cli, const char *s, size_t len);
int  ws_send_binary_frame(cli_client_t *cli, const opslet_frame_hdr_t *hdr, const void *payload);
int  ws_rpc_call(cli_client_t *cli, const char *op, const char *data_json,
                 uint32_t timeout_ms, bool allow_sigint_cancel,
                 opslet_envelope_t *out_env, cli_err_t *err);
void ws_send_file_abort(cli_client_t *cli, const char *xfer_id, uint32_t stream_id,
                        const char *reason);

/* HTTP transport (transport/http.c) */
bool cli_http_build_auth_headers(const cli_client_t *cli,
                                 const char *method, const char *full_url,
                                 const char *content_sha256_hex,
                                 const char *preset_req_nonce,
                                 char out_req_nonce[33],
                                 char *out_hdrs, size_t out_hdrs_cap);
bool cli_http_verify_resp(cli_client_t *cli, struct mg_http_message *hm,
                          const char *method, const char *full_url,
                          const char *req_nonce, bool check_body,
                          char out_expected_sha[65], char out_resp_nonce[33],
                          bool *out_calibrated);
bool cli_http_decrypt_resp_body(const cli_client_t *cli,
                                const char *req_nonce, const char *resp_nonce,
                                const char *wire, size_t wire_len,
                                char **out_body);
void http_detach_conn(cli_client_t *cli, struct mg_connection *c, bool conn_closed);
int  http_do_simple(cli_client_t *cli, const char *method, const char *url,
                    const char *content_type, const char *req_body, size_t req_len,
                    uint32_t timeout_ms, bool allow_sigint_cancel,
                    int *out_status, char **out_body, size_t *out_len, cli_err_t *err);
int  parse_rpc_envelope_result(const char *body, size_t body_len, int http_status,
                               opslet_envelope_t *out_env, cli_err_t *err);
int  http_rpc_call(cli_client_t *cli, const char *op, const char *data_json,
                   uint32_t timeout_ms, bool allow_sigint_cancel,
                   opslet_envelope_t *out_env, cli_err_t *err);
void parse_http_file_err(const char *body, size_t body_len,
                         int *io_code, char *io_msg, size_t msg_cap);

#endif /* OPSCTL_CLIENT_INTERNAL_H */
