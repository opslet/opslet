/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSCTL_CLIENT_H
#define OPSCTL_CLIENT_H

#include "args.h"
#include "opslet/config_defs.h"
#include "opslet/mg.h"
#include "opslet/protocol.h"
#include "opslet/sec.h"
#include "opslet/util.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    CLI_OK            =  0,
    CLI_E_NET         = -1,
    CLI_E_AUTH        = -2,
    CLI_E_PROTO       = -3,
    CLI_E_RPC         = -4,
    CLI_E_TIMEOUT     = -5,
    CLI_E_IO          = -6,
    CLI_E_CHECKSUM    = -7,
    CLI_E_INTERRUPTED = -8,
} cli_rc_t;

typedef struct {
    int  code;
    char msg[256];
} cli_err_t;

typedef struct cli_client cli_client_t;

typedef void (*cli_ws_msg_cb)(cli_client_t *cli, const struct mg_ws_message *wm, void *ctx);

struct cli_client {
    struct mg_mgr mgr;
    bool          mgr_inited;

    char        http_base[544];
    char        ws_url[576];
    char        connect_http_base[576];
    char        connect_ws_url[576];
    char        mqtt_url[576];
    char        connect_mqtt_url[576];
    char        dns_url[128];
    bool        use_custom_dns;
    bool        host_resolved;
    char        token[256];
    char        node_id[128];
    char        mqtt_prefix[128];
    char        mqtt_user[128];
    char        mqtt_pass[256];
    cli_proto_t proto;
    uint32_t    timeout_ms;
    bool        host_is_ws;
    bool        encrypt;

    /* Detected remote capabilities for --proto auto */
    bool ws_unavailable;
    bool http_unavailable;
    bool http_confirmed;

    /* Persistent WS connection */
    struct mg_connection *ws_conn;
    bool                  ws_open;
    bool                  ws_upgraded;
    bool                  ws_sec_ready;
    bool                  ws_handshake_done;
    int                   ws_handshake_status;
    bool                  ws_closed_flag;
    char                  ws_last_err[128];
    opslet_sec_session_t  ws_sec;
    cli_ws_msg_cb         ws_msg_cb;
    void                 *ws_cb_ctx;

    /* Persistent MQTT connection (single-node direct mode) */
    char                  mqtt_ctrl_id[65];
    char                  mqtt_client_id[65];
    char                  mqtt_topic_ctrl_down[384];
    char                  mqtt_topic_ctrl_up[384];
    char                  mqtt_topic_stream_down[384];
    char                  mqtt_topic_stream_up[384];
    char                  mqtt_aad_ctrl_down[400];
    char                  mqtt_aad_ctrl_up[400];
    char                  mqtt_aad_stream_down[400];
    char                  mqtt_aad_stream_up[400];
    char                  mqtt_channel_id[352];
    struct mg_connection *mqtt_conn;
    struct mg_iobuf       mqtt_ws_rx;
    bool                  mqtt_open;
    bool                  mqtt_broker_open;
    uint16_t              mqtt_sub_ctrl_pid;
    uint16_t              mqtt_sub_stream_pid;
    bool                  mqtt_sub_ctrl_acked;
    bool                  mqtt_sub_stream_acked;
    bool                  mqtt_sub_ready;
    bool                  mqtt_sec_ready;
    bool                  mqtt_handshake_done;
    int                   mqtt_handshake_status;
    bool                  mqtt_closed_flag;
    bool                  mqtt_auth_reset_flag;
    uint64_t              mqtt_last_reset_ms;
    uint64_t              mqtt_last_init_ms;
    uint64_t              mqtt_last_rx_ms;
    uint64_t              mqtt_last_tx_ms;
    uint64_t              mqtt_ping_sent_ms;
    bool                  mqtt_ping_pending;
    opslet_sec_session_t  mqtt_sec;
    char                  mqtt_last_err[128];

    int64_t  clock_offset_ms;
    uint64_t next_req_id;

#if !OPSLET_TLS_NONE
    char  *tls_ca_buf;
    size_t tls_ca_len;
    char  *tls_cert_buf;
    size_t tls_cert_len;
    char  *tls_key_buf;
    size_t tls_key_len;
    bool   tls_insecure;
#endif
};

typedef void (*cli_output_cb)(const uint8_t *data, size_t len, void *ctx);

typedef struct {
    const char           *cmd;
    const char           *script;
    size_t                script_len;
    const char           *cwd;
    const char           *shell_path;
    const cli_env_pair_t *envs;
    size_t                env_count;
    bool                  use_stdin;
    bool                  no_stream;
    uint32_t              timeout_ms;
    cli_output_cb         on_stdout;
    cli_output_cb         on_stderr;
    void                 *cb_ctx;
} cli_exec_req_t;

typedef struct {
    char     task_id[64];
    int      exit_code;
    char     reason[32];
    uint64_t duration_ms;
    bool     truncated;
    bool     killed_by_sigint;
} cli_exec_result_t;

typedef struct {
    uint64_t size;
    char     proto_used[16]; /* "http", "ws", or "mqtt" */
} cli_file_result_t;

/* Normalize a remote process exit code to 0..255 without folding non-zero
 * codes whose low byte is 0x00 (e.g. 256, 0x80070000) into 0 (success). */
static inline int cli_normalize_remote_exit_code(int code) {
    unsigned int low;
    if (code == 0) {
        return 0;
    }
    low = ((unsigned int) code) & 0xFFu;
    return (low == 0u) ? 1 : (int) low;
}

/* Signal and cross-platform stdio helpers */
void cli_install_signal_handlers(void);
bool cli_sigint_pending(void);
void cli_sigint_clear(void);
void cli_stdio_init(void);
void cli_stdio_flush(void);
bool cli_stdin_is_tty(void);
bool cli_stderr_is_tty(void);
int  cli_read_stdin(void *buf, size_t cap);
void cli_write_stdout(const uint8_t *buf, size_t len);
void cli_write_stderr(const uint8_t *buf, size_t len);
void cli_fputs_stdout(const char *s);
void cli_fputs_stderr(const char *s);
#define CLI_PRINTF_ATTR(fmt_idx, arg_idx) OPSLET_PRINTF_ATTR(fmt_idx, arg_idx)
void cli_printf_stdout(const char *fmt, ...) CLI_PRINTF_ATTR(1, 2);
void cli_printf_stderr(const char *fmt, ...) CLI_PRINTF_ATTR(1, 2);

#ifdef _WIN32
typedef struct {
    uint8_t  utf8_pend[4096];
    size_t   pend_pos;
    size_t   pend_len;
    uint16_t high_surrogate;
    bool     eof_latched;
} cli_win_con_in_t;

int cli_win_read_stdin_state(cli_win_con_in_t *con_in, void *buf, size_t cap);
#endif

/* Client lifecycle */
int  cli_client_init(cli_client_t *cli, const cli_args_t *args, cli_err_t *err);
void cli_client_free(cli_client_t *cli);

/* Drive keepalive/AUTH_RESET state when the caller waits without I/O (e.g. shell) */
void cli_client_tick(cli_client_t *cli);

/* Generic control-plane RPC (auto-adapts HTTP/WS, or uses MQTT) */
int cli_rpc_call(cli_client_t *cli, const char *op, const char *data_json,
                 uint32_t timeout_ms, opslet_envelope_t *out_env, cli_err_t *err);

/* Task log fetch (uses GET /v1/tasks/{id}/log on HTTP or exec.log on WS/MQTT) */
int cli_task_log_fetch(cli_client_t *cli, const char *task_id, uint64_t offset, uint32_t limit,
                       opslet_envelope_t *out_env, cli_err_t *err);

/* Command/script execution with WS/MQTT streaming + HTTP polling fallback + SIGINT kill */
int cli_exec_run(cli_client_t *cli, const cli_exec_req_t *req,
                 cli_exec_result_t *out_res, cli_err_t *err);

/* Streaming file upload / download with per-segment SHA256 verification and resume */
int cli_file_put(cli_client_t *cli, const char *local_path, const char *remote_path,
                 bool has_mode, uint32_t mode, bool overwrite, bool resume, bool show_progress,
                 cli_file_result_t *out_res, cli_err_t *err);

int cli_file_get(cli_client_t *cli, const char *remote_path, const char *local_path,
                 bool resume, bool show_progress, cli_file_result_t *out_res, cli_err_t *err);

#endif /* OPSCTL_CLIENT_H */
