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
#include "opslet/log.h"
#include "opslet/pal.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * Command execution (WS streaming + HTTP polling fallback + --no-stream)
 * ========================================================================= */

static char *read_all_stdin(size_t *out_len, bool *out_interrupted, cli_err_t *err) {
    size_t cap = 4096u;
    size_t len = 0u;
    char *buf;

    if (out_interrupted != NULL) {
        *out_interrupted = false;
    }
    buf = (char *) malloc(cap);
    if (buf == NULL) {
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        return NULL;
    }
    for (;;) {
        int n;
        if (cli_sigint_pending()) {
            free(buf);
            if (out_interrupted != NULL) {
                *out_interrupted = true;
            }
            set_cli_err(err, OPSLET_ERR_TIMEOUT, "interrupted");
            return NULL;
        }
        if (len == CLI_SYNC_STDIN_MAX) {
            char extra;
            n = cli_read_stdin(&extra, 1u);
            if (n < 0) {
                if (errno == EINTR) {
                    if (cli_sigint_pending()) {
                        free(buf);
                        if (out_interrupted != NULL) {
                            *out_interrupted = true;
                        }
                        set_cli_err(err, OPSLET_ERR_TIMEOUT, "interrupted");
                        return NULL;
                    }
                    continue;
                }
                free(buf);
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to read stdin");
                return NULL;
            }
            if (n == 0) {
                break;
            }
            free(buf);
            set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "stdin too large for --no-stream");
            return NULL;
        }
        if (len + 4096u > cap && cap < CLI_SYNC_STDIN_MAX + 1u) {
            size_t ncap = cap * 2u;
            char *nb;
            if (ncap > CLI_SYNC_STDIN_MAX + 1u) {
                ncap = CLI_SYNC_STDIN_MAX + 1u;
            }
            nb = (char *) realloc(buf, ncap);
            if (nb == NULL) {
                free(buf);
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
                return NULL;
            }
            buf = nb;
            cap = ncap;
        }
        n = cli_read_stdin(buf + len, cap - len - 1u);
        if (n < 0) {
            if (errno == EINTR) {
                if (cli_sigint_pending()) {
                    free(buf);
                    if (out_interrupted != NULL) {
                        *out_interrupted = true;
                    }
                    set_cli_err(err, OPSLET_ERR_TIMEOUT, "interrupted");
                    return NULL;
                }
                continue;
            }
            free(buf);
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to read stdin");
            return NULL;
        }
        if (n == 0) {
            break;
        }
        len += (size_t) n;
    }
    buf[len] = '\0';
    *out_len = len;
    return buf;
}

static char *build_exec_run_data(const cli_exec_req_t *req, bool stream_mode,
                                 const char *sync_stdin, size_t sync_stdin_len) {
    opslet_jbuf_t jb;
    bool first = true;

    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_char(&jb, '{');

    if (req->script != NULL && req->script_len > 0u) {
        (void) opslet_jbuf_append_cstr(&jb, "\"script\":");
        (void) opslet_jbuf_append_json_str(&jb, req->script, req->script_len);
        first = false;
    } else if (req->cmd != NULL) {
        (void) opslet_jbuf_append_cstr(&jb, "\"cmd\":");
        (void) opslet_jbuf_append_json_cstr(&jb, req->cmd);
        first = false;
    }

    if (req->shell_path != NULL && req->shell_path[0] != '\0') {
        if (!first) (void) opslet_jbuf_append_char(&jb, ',');
        (void) opslet_jbuf_append_cstr(&jb, "\"shell\":");
        (void) opslet_jbuf_append_json_cstr(&jb, req->shell_path);
        first = false;
    }

    if (req->cwd != NULL && req->cwd[0] != '\0') {
        if (!first) (void) opslet_jbuf_append_char(&jb, ',');
        (void) opslet_jbuf_append_cstr(&jb, "\"cwd\":");
        (void) opslet_jbuf_append_json_cstr(&jb, req->cwd);
        first = false;
    }

    if (req->env_count > 0u && req->envs != NULL) {
        size_t i;
        if (!first) (void) opslet_jbuf_append_char(&jb, ',');
        (void) opslet_jbuf_append_cstr(&jb, "\"env\":{");
        for (i = 0; i < req->env_count; i++) {
            if (i > 0u) (void) opslet_jbuf_append_char(&jb, ',');
            (void) opslet_jbuf_append_json_cstr(&jb, req->envs[i].key);
            (void) opslet_jbuf_append_char(&jb, ':');
            (void) opslet_jbuf_append_json_cstr(&jb, req->envs[i].val);
        }
        (void) opslet_jbuf_append_char(&jb, '}');
        first = false;
    }

    if (sync_stdin != NULL && sync_stdin_len > 0u) {
        if (!first) (void) opslet_jbuf_append_char(&jb, ',');
        (void) opslet_jbuf_append_cstr(&jb, "\"stdin\":");
        (void) opslet_jbuf_append_json_str(&jb, sync_stdin, sync_stdin_len);
        first = false;
    }

    if (!first) (void) opslet_jbuf_append_char(&jb, ',');
    (void) opslet_jbuf_append_cstr(&jb, "\"stdin_eof\":");
    (void) opslet_jbuf_append_bool(&jb, (!stream_mode) || (!req->use_stdin));
    (void) opslet_jbuf_append_cstr(&jb, ",\"timeout_ms\":");
    (void) opslet_jbuf_append_u64(&jb, req->timeout_ms);
    (void) opslet_jbuf_append_cstr(&jb, ",\"stream\":");
    (void) opslet_jbuf_append_bool(&jb, stream_mode);
    (void) opslet_jbuf_append_char(&jb, '}');

    return opslet_jbuf_detach(&jb, NULL);
}

#define CLI_MQTT_EARLY_FRAME_MAX 128u
#define CLI_MQTT_EARLY_BYTES_MAX (256u * 1024u)
#define CLI_MQTT_EOF_GRACE_MS    2000ULL

typedef struct {
    uint32_t stream_id;
    uint8_t  kind;
    uint8_t  flags;
    uint8_t *payload;
    size_t   len;
} ws_exec_early_frame_t;

typedef struct {
    const cli_exec_req_t  *req;
    const char            *run_req_id;
    bool                   is_mqtt;
    bool                   got_run_resp;
    bool                   run_err;
    int                    run_err_code;
    char                   run_err_msg[128];

    char                   task_id[64];
    uint32_t               stream_id;

    bool                   got_stream_eof;
    bool                   got_exit;
    int                    exit_code;
    char                   reason[32];
    uint64_t               duration_ms;

    ws_exec_early_frame_t *early_frames;
    size_t                 early_count;
    size_t                 early_cap;
    size_t                 early_bytes;
} ws_exec_ctx_t;

static void ws_exec_deliver_stream_frame(ws_exec_ctx_t *ec, uint8_t kind, uint8_t flags,
                                         const uint8_t *payload, size_t len) {
    if (len > 0u && payload != NULL) {
        if (kind == (uint8_t) OPSLET_KIND_STDOUT && ec->req->on_stdout != NULL) {
            ec->req->on_stdout(payload, len, ec->req->cb_ctx);
        } else if (kind == (uint8_t) OPSLET_KIND_STDERR && ec->req->on_stderr != NULL) {
            ec->req->on_stderr(payload, len, ec->req->cb_ctx);
        }
    }
    if ((flags & OPSLET_FLAG_EOF) != 0u &&
        (kind == (uint8_t) OPSLET_KIND_STDOUT || kind == (uint8_t) OPSLET_KIND_STDERR)) {
        ec->got_stream_eof = true;
    }
}

static void ws_exec_early_free(ws_exec_ctx_t *ec) {
    size_t i;
    if (ec->early_frames != NULL) {
        for (i = 0u; i < ec->early_count; i++) {
            free(ec->early_frames[i].payload);
        }
        free(ec->early_frames);
        ec->early_frames = NULL;
    }
    ec->early_count = 0u;
    ec->early_cap = 0u;
    ec->early_bytes = 0u;
}

static void ws_exec_early_push(ws_exec_ctx_t *ec, const opslet_frame_view_t *frame) {
    size_t flen;
    uint8_t *copy = NULL;

    if (frame->hdr.stream_id == 0u ||
        (frame->hdr.kind != (uint8_t) OPSLET_KIND_STDOUT &&
         frame->hdr.kind != (uint8_t) OPSLET_KIND_STDERR)) {
        return;
    }
    flen = (size_t) frame->hdr.len;
    if (ec->early_count >= CLI_MQTT_EARLY_FRAME_MAX ||
        flen > CLI_MQTT_EARLY_BYTES_MAX ||
        ec->early_bytes > CLI_MQTT_EARLY_BYTES_MAX - flen) {
        return;
    }
    if (ec->early_count == ec->early_cap) {
        size_t new_cap = (ec->early_cap == 0u) ? 16u : (ec->early_cap * 2u);
        ws_exec_early_frame_t *nf;
        if (new_cap > CLI_MQTT_EARLY_FRAME_MAX) {
            new_cap = CLI_MQTT_EARLY_FRAME_MAX;
        }
        nf = (ws_exec_early_frame_t *) realloc(ec->early_frames, new_cap * sizeof(*nf));
        if (nf == NULL) {
            return;
        }
        ec->early_frames = nf;
        ec->early_cap = new_cap;
    }
    if (flen > 0u) {
        if (frame->payload == NULL) {
            return;
        }
        copy = (uint8_t *) malloc(flen);
        if (copy == NULL) {
            return;
        }
        memcpy(copy, frame->payload, flen);
    }
    ec->early_frames[ec->early_count].stream_id = frame->hdr.stream_id;
    ec->early_frames[ec->early_count].kind = frame->hdr.kind;
    ec->early_frames[ec->early_count].flags = frame->hdr.flags;
    ec->early_frames[ec->early_count].payload = copy;
    ec->early_frames[ec->early_count].len = flen;
    ec->early_count++;
    ec->early_bytes += flen;
}

static void ws_exec_early_replay(ws_exec_ctx_t *ec) {
    size_t i;
    if (ec->stream_id != 0u) {
        for (i = 0u; i < ec->early_count; i++) {
            const ws_exec_early_frame_t *ef = &ec->early_frames[i];
            if (ef->stream_id == ec->stream_id) {
                ws_exec_deliver_stream_frame(ec, ef->kind, ef->flags, ef->payload, ef->len);
            }
        }
    }
    ws_exec_early_free(ec);
}

static void ws_exec_msg_cb(cli_client_t *cli, const struct mg_ws_message *wm, void *ctx) {
    ws_exec_ctx_t *ec = (ws_exec_ctx_t *) ctx;
    uint8_t op;
    (void) cli;

    if (wm == NULL) {
        return;
    }
    op = wm->flags & 0x0Fu;

    if (op == WEBSOCKET_OP_BINARY) {
        opslet_frame_view_t frame;
        if (opslet_frame_decode_one((const uint8_t *) wm->data.buf, wm->data.len, &frame) != OPSLET_OK) {
            return;
        }
        if (ec->is_mqtt && !ec->got_run_resp) {
            ws_exec_early_push(ec, &frame);
            return;
        }
        if (ec->run_err || ec->task_id[0] == '\0' || ec->stream_id == 0u ||
            frame.hdr.stream_id != ec->stream_id) {
            return;
        }
        ws_exec_deliver_stream_frame(ec, frame.hdr.kind, frame.hdr.flags,
                                     frame.payload, (size_t) frame.hdr.len);
    } else if (op == WEBSOCKET_OP_TEXT) {
        opslet_envelope_t env;
        if (opslet_envelope_parse(wm->data.buf, wm->data.len, &env) != OPSLET_OK) {
            return;
        }
        if (strcmp(env.type, "resp") == 0 && strcmp(env.id, ec->run_req_id) == 0) {
            ec->got_run_resp = true;
            if (env.has_err) {
                ec->run_err = true;
                ec->run_err_code = env.err_code;
                opslet_snprintf(ec->run_err_msg, sizeof(ec->run_err_msg), "%s",
                         env.err_msg[0] != '\0' ? env.err_msg : opslet_err_name(env.err_code));
                ws_exec_early_free(ec);
            } else if (env.raw_data_json != NULL) {
                (void) opslet_json_get_str(env.raw_data_json, env.raw_data_len, "task_id",
                                           ec->task_id, sizeof(ec->task_id));
                (void) opslet_json_get_u32(env.raw_data_json, env.raw_data_len, "stream_id",
                                           &ec->stream_id);
                if (ec->task_id[0] != '\0' && ec->stream_id != 0u) {
                    ws_exec_early_replay(ec);
                } else {
                    ws_exec_early_free(ec);
                }
            } else {
                ws_exec_early_free(ec);
            }
        } else if (strcmp(env.type, "event") == 0 && strcmp(env.op, "exec.exit") == 0 &&
                   env.raw_data_json != NULL) {
            char ev_tid[64];
            uint32_t ev_sid = 0u;
            ev_tid[0] = '\0';
            (void) opslet_json_get_str(env.raw_data_json, env.raw_data_len, "task_id",
                                       ev_tid, sizeof(ev_tid));
            (void) opslet_json_get_u32(env.raw_data_json, env.raw_data_len, "stream_id", &ev_sid);

            if ((ec->task_id[0] != '\0' && strcmp(ev_tid, ec->task_id) == 0) ||
                (ec->stream_id != 0u && ev_sid == ec->stream_id)) {
                int code = 0;
                uint64_t dur = 0u;
                (void) opslet_json_get_int(env.raw_data_json, env.raw_data_len, "exit_code", &code);
                (void) opslet_json_get_u64(env.raw_data_json, env.raw_data_len, "duration_ms", &dur);
                if (opslet_json_get_str(env.raw_data_json, env.raw_data_len, "reason",
                                        ec->reason, sizeof(ec->reason)) != OPSLET_OK) {
                    opslet_snprintf(ec->reason, sizeof(ec->reason), "%s", "ok");
                }
                ec->exit_code = code;
                ec->duration_ms = dur;
                ec->got_exit = true;
            }
        }
        opslet_envelope_free(&env);
    }
}

static void ws_send_exec_kill(cli_client_t *cli, const char *task_id) {
    opslet_jbuf_t jb;
    char *data;
    char req_id[32];
    size_t rlen = 0u;
    char *req_str;

    if (task_id == NULL || task_id[0] == '\0') {
        return;
    }
    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"task_id\":");
    (void) opslet_jbuf_append_json_cstr(&jb, task_id);
    (void) opslet_jbuf_append_char(&jb, '}');
    data = opslet_jbuf_detach(&jb, NULL);
    if (data == NULL) {
        return;
    }
    next_req_id(cli, req_id, sizeof(req_id));
    req_str = opslet_envelope_build_req(req_id, "exec.kill", (int64_t) pal_wall_time_ms(),
                                        data, &rlen);
    free(data);
    if (req_str != NULL) {
        (void) ws_send_text(cli, req_str, rlen);
        free(req_str);
    }
}

static int exec_run_ws(cli_client_t *cli, const cli_exec_req_t *req,
                       cli_exec_result_t *out_res, cli_err_t *err) {
    char req_id[32];
    char *data_json;
    char *req_str;
    size_t rlen = 0u;
    ws_exec_ctx_t ec;
    uint64_t start_ms;
    uint64_t resp_timeout_ms;
    uint64_t resp_deadline_ms;
    uint64_t deadline_ms;
    bool stdin_eof_sent = !req->use_stdin;
    cli_stdin_pump_t stdin_pump;
    uint32_t stdin_seq = 0u;
    bool kill_sent = false;
    uint64_t kill_deadline_ms = 0u;
    int attempt;
    int max_attempts = (cli->proto == CLI_PROTO_MQTT) ? 2 : 1;
    int rc;

    cli_stdin_pump_init(&stdin_pump);

    data_json = build_exec_run_data(req, true, NULL, 0u);
    if (data_json == NULL) {
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        return CLI_E_PROTO;
    }

    start_ms = pal_time_ms();
    resp_timeout_ms = (uint64_t) (req->timeout_ms > 0u ? req->timeout_ms : cli->timeout_ms);
    if (resp_timeout_ms == 0u) {
        resp_timeout_ms = 15000ULL;
    }
    resp_deadline_ms = start_ms + resp_timeout_ms;
    deadline_ms = resp_deadline_ms + 3000ULL;

    for (attempt = 0; attempt < max_attempts; attempt++) {
        bool retry_auth_reset = false;
        uint32_t connect_tmo;

        if (attempt == 0) {
            connect_tmo = cli->timeout_ms;
        } else {
            uint64_t now_ms = pal_time_ms();
            uint64_t rem64;
            if (now_ms >= resp_deadline_ms) {
                free(data_json);
                set_cli_err(err, OPSLET_ERR_TIMEOUT, "command execution timed out");
                return CLI_E_TIMEOUT;
            }
            rem64 = resp_deadline_ms - now_ms;
            connect_tmo = (rem64 > (uint64_t) UINT32_MAX) ? UINT32_MAX : (uint32_t) rem64;
            if (connect_tmo == 0u) {
                connect_tmo = 1u;
            }
        }

        rc = ws_ensure_connected(cli, connect_tmo, err);
        if (rc != CLI_OK) {
            free(data_json);
            return rc;
        }

        next_req_id(cli, req_id, sizeof(req_id));
        req_str = opslet_envelope_build_req(req_id, "exec.run", (int64_t) pal_wall_time_ms(),
                                            data_json, &rlen);
        if (req_str == NULL) {
            free(data_json);
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
            return CLI_E_PROTO;
        }

        memset(&ec, 0, sizeof(ec));
        ec.req = req;
        ec.run_req_id = req_id;
        ec.is_mqtt = (cli->proto == CLI_PROTO_MQTT);
        opslet_snprintf(ec.reason, sizeof(ec.reason), "%s", "ok");

        cli->ws_msg_cb = ws_exec_msg_cb;
        cli->ws_cb_ctx = &ec;
        cli_stream_clear_closed(cli);

        if (ws_send_text(cli, req_str, rlen) != 0) {
            free(req_str);
            free(data_json);
            ws_exec_early_free(&ec);
            cli->ws_msg_cb = NULL;
            cli->ws_cb_ctx = NULL;
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR,
                        cli->proto == CLI_PROTO_MQTT ? "failed to send exec.run over MQTT"
                                                     : "failed to send exec.run over WebSocket");
            return CLI_E_NET;
        }
        free(req_str);

        if (attempt == 0) {
            start_ms = pal_time_ms();
            resp_deadline_ms = start_ms + resp_timeout_ms;
            deadline_ms = resp_deadline_ms + 3000ULL;
        }

        while (!ec.got_exit) {
            uint64_t now_ms = pal_time_ms();

            if (ec.got_run_resp && ec.run_err) {
                ws_exec_early_free(&ec);
                cli_stdin_pump_stop(&stdin_pump);
                cli->ws_msg_cb = NULL;
                cli->ws_cb_ctx = NULL;
                free(data_json);
                set_cli_err(err, ec.run_err_code, ec.run_err_msg);
                return (ec.run_err_code == OPSLET_ERR_UNAUTHORIZED) ? CLI_E_AUTH : CLI_E_RPC;
            }

            if (ec.got_run_resp && (ec.task_id[0] == '\0' || ec.stream_id == 0u)) {
                ws_exec_early_free(&ec);
                cli_stdin_pump_stop(&stdin_pump);
                cli->ws_msg_cb = NULL;
                cli->ws_cb_ctx = NULL;
                free(data_json);
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR,
                            "invalid exec.run response: missing task_id or stream_id");
                return CLI_E_PROTO;
            }

            if (cli->proto == CLI_PROTO_MQTT && cli->mqtt_auth_reset_flag) {
                if (!ec.got_run_resp && attempt + 1 < max_attempts) {
                    retry_auth_reset = true;
                    break;
                }
                ws_exec_early_free(&ec);
                cli_stdin_pump_stop(&stdin_pump);
                cli->ws_msg_cb = NULL;
                cli->ws_cb_ctx = NULL;
                free(data_json);
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "MQTT session reset during exec");
                return CLI_E_NET;
            }
            if (cli_stream_closed(cli)) {
                ws_exec_early_free(&ec);
                cli_stdin_pump_stop(&stdin_pump);
                cli->ws_msg_cb = NULL;
                cli->ws_cb_ctx = NULL;
                free(data_json);
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "connection closed during exec");
                return CLI_E_NET;
            }

            if (ec.got_run_resp && !stdin_eof_sent && !kill_sent && !cli_sigint_pending() &&
                ec.stream_id != 0u && cli_send_buf_len(cli) < CLI_WS_STDIN_HIGH_WATER) {
                uint8_t sbuf[16384];
                int n;
                if (cli_stdin_pump_start(&stdin_pump, true) != 0) {
                    ws_exec_early_free(&ec);
                    cli_stdin_pump_stop(&stdin_pump);
                    if (ec.task_id[0] != '\0') {
                        ws_send_exec_kill(cli, ec.task_id);
                        cli_poll_events(cli, 10);
                    }
                    cli->ws_msg_cb = NULL;
                    cli->ws_cb_ctx = NULL;
                    free(data_json);
                    set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to start stdin reader");
                    return CLI_E_IO;
                }
                n = cli_stdin_pump_try_read(&stdin_pump, sbuf, sizeof(sbuf));
                if (n > 0) {
                    opslet_frame_hdr_t hdr;
                    hdr.ver = OPSLET_PROTO_VER;
                    hdr.kind = (uint8_t) OPSLET_KIND_STDIN;
                    hdr.stream_id = ec.stream_id;
                    hdr.seq = stdin_seq;
                    hdr.flags = 0u;
                    hdr.len = (uint32_t) n;
                    if (ws_send_binary_frame(cli, &hdr, sbuf) != 0) {
                        ws_exec_early_free(&ec);
                        cli_stdin_pump_stop(&stdin_pump);
                        cli->ws_msg_cb = NULL;
                        cli->ws_cb_ctx = NULL;
                        free(data_json);
                        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to send stdin frame");
                        return CLI_E_NET;
                    }
                    stdin_seq++;
                } else if (n == 0) {
                    opslet_frame_hdr_t hdr;
                    hdr.ver = OPSLET_PROTO_VER;
                    hdr.kind = (uint8_t) OPSLET_KIND_STDIN;
                    hdr.stream_id = ec.stream_id;
                    hdr.seq = stdin_seq;
                    hdr.flags = OPSLET_FLAG_EOF;
                    hdr.len = 0u;
                    if (ws_send_binary_frame(cli, &hdr, NULL) != 0) {
                        ws_exec_early_free(&ec);
                        cli_stdin_pump_stop(&stdin_pump);
                        cli->ws_msg_cb = NULL;
                        cli->ws_cb_ctx = NULL;
                        free(data_json);
                        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to send stdin EOF");
                        return CLI_E_NET;
                    }
                    stdin_seq++;
                    stdin_eof_sent = true;
                    cli_stdin_pump_stop(&stdin_pump);
                }
            }

            if (cli_sigint_pending() && !kill_sent) {
                if (!ec.got_run_resp) {
                    ws_exec_early_free(&ec);
                    cli_stdin_pump_stop(&stdin_pump);
                    cli->ws_msg_cb = NULL;
                    cli->ws_cb_ctx = NULL;
                    free(data_json);
                    set_cli_err(err, OPSLET_ERR_TIMEOUT, "interrupted");
                    return CLI_E_INTERRUPTED;
                }
                if (ec.task_id[0] != '\0') {
                    cli_stdin_pump_stop(&stdin_pump);
                    ws_send_exec_kill(cli, ec.task_id);
                    kill_sent = true;
                    kill_deadline_ms = now_ms + CLI_KILL_WAIT_MS;
                }
            }

            if (kill_sent && now_ms >= kill_deadline_ms) {
                ec.exit_code = 130;
                opslet_snprintf(ec.reason, sizeof(ec.reason), "%s", "killed");
                ec.duration_ms = now_ms - start_ms;
                break;
            }

            if (!kill_sent && ((!ec.got_run_resp && now_ms >= resp_deadline_ms) ||
                               now_ms >= deadline_ms)) {
                ws_exec_early_free(&ec);
                cli_stdin_pump_stop(&stdin_pump);
                cli->ws_msg_cb = NULL;
                cli->ws_cb_ctx = NULL;
                free(data_json);
                set_cli_err(err, OPSLET_ERR_TIMEOUT, "command execution timed out");
                return CLI_E_TIMEOUT;
            }

            cli_poll_events(cli, (!stdin_eof_sent || kill_sent) ? 5 : 25);
        }

        cli_stdin_pump_stop(&stdin_pump);

        if (retry_auth_reset) {
            ws_exec_early_free(&ec);
            cli->ws_msg_cb = NULL;
            cli->ws_cb_ctx = NULL;
            continue;
        }

        if (ec.got_run_resp && ec.run_err) {
            ws_exec_early_free(&ec);
            cli->ws_msg_cb = NULL;
            cli->ws_cb_ctx = NULL;
            free(data_json);
            set_cli_err(err, ec.run_err_code, ec.run_err_msg);
            return (ec.run_err_code == OPSLET_ERR_UNAUTHORIZED) ? CLI_E_AUTH : CLI_E_RPC;
        }

        if (ec.got_run_resp && (ec.task_id[0] == '\0' || ec.stream_id == 0u)) {
            ws_exec_early_free(&ec);
            cli->ws_msg_cb = NULL;
            cli->ws_cb_ctx = NULL;
            free(data_json);
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR,
                        "invalid exec.run response: missing task_id or stream_id");
            return CLI_E_PROTO;
        }

        /* Over MQTT, ctrl/up (exec.exit) can overtake stream/up (trailing output
         * and OPSLET_FLAG_EOF); drain up to a short grace window after exec.exit. */
        if (cli->proto == CLI_PROTO_MQTT && ec.got_exit && !ec.got_stream_eof) {
            uint64_t eof_deadline_ms = pal_time_ms() + CLI_MQTT_EOF_GRACE_MS;
            if (kill_sent && kill_deadline_ms < eof_deadline_ms) {
                eof_deadline_ms = kill_deadline_ms;
            }
            while (!ec.got_stream_eof) {
                uint64_t now_ms = pal_time_ms();
                uint64_t rem_ms;
                int wait_ms;
                if (cli->mqtt_auth_reset_flag || cli_stream_closed(cli)) {
                    break;
                }
                if (!kill_sent && cli_sigint_pending()) {
                    break;
                }
                if (now_ms >= eof_deadline_ms) {
                    break;
                }
                rem_ms = eof_deadline_ms - now_ms;
                wait_ms = (rem_ms < 5ULL) ? (int) rem_ms : 5;
                cli_poll_events(cli, wait_ms);
            }
        }

        ws_exec_early_free(&ec);
        cli->ws_msg_cb = NULL;
        cli->ws_cb_ctx = NULL;
        break;
    }

    free(data_json);

    opslet_snprintf(out_res->task_id, sizeof(out_res->task_id), "%s", ec.task_id);
    out_res->exit_code = ec.exit_code;
    opslet_snprintf(out_res->reason, sizeof(out_res->reason), "%s", ec.reason);
    out_res->duration_ms = ec.duration_ms;
    out_res->killed_by_sigint = kill_sent;
    return CLI_OK;
}

static int http_send_stdin_chunk(cli_client_t *cli, const char *task_id,
                                 const uint8_t *buf, size_t len, bool eof,
                                 uint32_t timeout_ms, bool *out_remote_closed,
                                 cli_err_t *err) {
    opslet_jbuf_t jb;
    char *data;
    opslet_envelope_t env;
    cli_err_t local_err;
    uint32_t t;
    int rc;

    if (out_remote_closed != NULL) {
        *out_remote_closed = false;
    }

    if (buf != NULL && len > 0u && memchr(buf, '\0', len) != NULL) {
        set_cli_err(err, OPSLET_ERR_BAD_REQUEST,
                    "binary stdin requires WebSocket streaming (--proto ws)");
        return CLI_E_PROTO;
    }

    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"task_id\":");
    (void) opslet_jbuf_append_json_cstr(&jb, task_id);
    if (buf != NULL && len > 0u) {
        (void) opslet_jbuf_append_cstr(&jb, ",\"data\":");
        (void) opslet_jbuf_append_json_str(&jb, (const char *) buf, len);
    }
    (void) opslet_jbuf_append_cstr(&jb, ",\"eof\":");
    (void) opslet_jbuf_append_bool(&jb, eof);
    (void) opslet_jbuf_append_char(&jb, '}');

    data = opslet_jbuf_detach(&jb, NULL);
    if (data == NULL) {
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        return CLI_E_PROTO;
    }
    t = (cli->timeout_ms > 0u && cli->timeout_ms < 10000u) ? cli->timeout_ms : 10000u;
    if (timeout_ms > 0u && timeout_ms < t) {
        t = timeout_ms;
    }
    {
        uint64_t retry_deadline = pal_time_ms() + (uint64_t) t;
        for (;;) {
            uint64_t now_ms = pal_time_ms();
            uint32_t step_timeout = (retry_deadline > now_ms)
                                        ? (uint32_t) (retry_deadline - now_ms)
                                        : 500u;
            memset(&local_err, 0, sizeof(local_err));
            rc = http_rpc_call(cli, "exec.stdin", data, step_timeout, true, &env, &local_err);
            if (rc == CLI_OK) {
                free(data);
                opslet_envelope_free(&env);
                return CLI_OK;
            }
            if (rc == CLI_E_RPC && local_err.code == OPSLET_ERR_BUSY &&
                !cli_sigint_pending() && pal_time_ms() < retry_deadline) {
                mg_mgr_poll(&cli->mgr, 40);
                continue;
            }
            break;
        }
    }
    free(data);
    /* Signal caller to stop pumping stdin when remote task already exited */
    if (rc == CLI_E_RPC && local_err.code == OPSLET_ERR_CONFLICT) {
        if (out_remote_closed != NULL) {
            *out_remote_closed = true;
        }
        return CLI_OK;
    }
    if (rc == CLI_E_INTERRUPTED) {
        return CLI_E_INTERRUPTED;
    }
    if (err != NULL) {
        *err = local_err;
    }
    return rc;
}

static void http_send_exec_kill(cli_client_t *cli, const char *task_id) {
    opslet_jbuf_t jb;
    char *data;
    opslet_envelope_t env;
    cli_err_t ign_err;

    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"task_id\":");
    (void) opslet_jbuf_append_json_cstr(&jb, task_id);
    (void) opslet_jbuf_append_char(&jb, '}');
    data = opslet_jbuf_detach(&jb, NULL);
    if (data == NULL) {
        return;
    }
    {
        uint32_t t = (cli->timeout_ms > 0u && cli->timeout_ms < 5000u) ? cli->timeout_ms : 5000u;
        if (http_rpc_call(cli, "exec.kill", data, t, false, &env, &ign_err) == CLI_OK) {
            opslet_envelope_free(&env);
        }
    }
    free(data);
}

static void http_fetch_exec_status(cli_client_t *cli, const char *task_id,
                                   int *exit_code, char *reason_buf, size_t reason_cap) {
    opslet_jbuf_t jb;
    char *data;
    opslet_envelope_t env;
    cli_err_t ign_err;
    uint32_t t;

    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"task_id\":");
    (void) opslet_jbuf_append_json_cstr(&jb, task_id);
    (void) opslet_jbuf_append_char(&jb, '}');
    data = opslet_jbuf_detach(&jb, NULL);
    if (data == NULL) {
        return;
    }

    memset(&ign_err, 0, sizeof(ign_err));
    t = (cli->timeout_ms > 0u && cli->timeout_ms < 5000u) ? cli->timeout_ms : 5000u;
    if (http_rpc_call(cli, "exec.status", data, t, false, &env, &ign_err) == CLI_OK) {
        if (env.raw_data_json != NULL) {
            char st_reason[32];
            int st_ec = 0;
            st_reason[0] = '\0';
            if (reason_buf != NULL && reason_cap > 0u &&
                opslet_json_get_str(env.raw_data_json, env.raw_data_len, "reason",
                                    st_reason, sizeof(st_reason)) == OPSLET_OK &&
                st_reason[0] != '\0') {
                opslet_snprintf(reason_buf, reason_cap, "%s", st_reason);
            }
            if (exit_code != NULL &&
                opslet_json_get_int(env.raw_data_json, env.raw_data_len, "exit_code",
                                    &st_ec) == OPSLET_OK) {
                *exit_code = st_ec;
            }
        }
        opslet_envelope_free(&env);
    }
    free(data);
}

static void fill_sigint_killed_result(cli_exec_result_t *out_res, const char *task_id,
                                      uint64_t start_ms, uint64_t now_ms) {
    opslet_snprintf(out_res->task_id, sizeof(out_res->task_id), "%s", task_id);
    out_res->exit_code = 130;
    opslet_snprintf(out_res->reason, sizeof(out_res->reason), "%s", "killed");
    out_res->duration_ms = now_ms - start_ms;
    out_res->killed_by_sigint = true;
}

static int exec_run_http_stream(cli_client_t *cli, const cli_exec_req_t *req,
                                cli_exec_result_t *out_res, cli_err_t *err) {
    char *data_json;
    opslet_envelope_t run_env;
    char task_id[64];
    uint64_t offset = 0u;
    uint64_t start_ms;
    uint64_t deadline_ms;
    bool stdin_eof_sent = !req->use_stdin;
    cli_stdin_pump_t stdin_pump;
    bool kill_sent = false;
    uint64_t kill_deadline_ms = 0u;
    uint32_t poll_ms = 40u;
    int rc;

    cli_stdin_pump_init(&stdin_pump);

    data_json = build_exec_run_data(req, true, NULL, 0u);
    if (data_json == NULL) {
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        return CLI_E_PROTO;
    }

    rc = http_rpc_call(cli, "exec.run", data_json, cli->timeout_ms, true, &run_env, err);
    free(data_json);
    if (rc != CLI_OK) {
        return rc;
    }

    task_id[0] = '\0';
    if (run_env.raw_data_json != NULL) {
        (void) opslet_json_get_str(run_env.raw_data_json, run_env.raw_data_len, "task_id",
                                   task_id, sizeof(task_id));
    }
    opslet_envelope_free(&run_env);

    if (task_id[0] == '\0') {
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "missing task_id in exec.run response");
        return CLI_E_PROTO;
    }

    start_ms = pal_time_ms();
    deadline_ms = start_ms + (uint64_t) (req->timeout_ms > 0u ? req->timeout_ms : cli->timeout_ms) + 3000ULL;
    if (cli_stdin_pump_start(&stdin_pump, req->use_stdin) != 0) {
        http_send_exec_kill(cli, task_id);
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to start stdin reader");
        return CLI_E_IO;
    }

    for (;;) {
        opslet_envelope_t log_env;
        uint64_t next_off = offset;
        bool eof = false;
        int exit_code = 0;
        char *chunk = NULL;
        size_t chunk_len = 0u;
        uint64_t now_ms = pal_time_ms();
        uint32_t fetch_timeout_ms;
        bool sent_stdin = false;

        /* Pump at most one local stdin chunk per iteration so log polling,
         * Ctrl-C, and timeout checks are never starved. */
        if (!stdin_eof_sent && !kill_sent && !cli_sigint_pending() && now_ms < deadline_ms) {
            uint8_t sbuf[16384];
            int n = cli_stdin_pump_try_read(&stdin_pump, sbuf, sizeof(sbuf));
            if (n >= 0) {
                uint64_t rem_ms = deadline_ms - now_ms;
                uint32_t stdin_timeout_ms =
                    (rem_ms < 10000ULL) ? (uint32_t) rem_ms : 10000u;
                bool remote_closed = false;
                if (stdin_timeout_ms == 0u) {
                    stdin_timeout_ms = 1u;
                }
                if (n > 0) {
                    rc = http_send_stdin_chunk(cli, task_id, sbuf, (size_t) n, false,
                                               stdin_timeout_ms, &remote_closed, err);
                    if (rc == CLI_OK) {
                        if (remote_closed) {
                            stdin_eof_sent = true;
                            cli_stdin_pump_stop(&stdin_pump);
                        } else {
                            sent_stdin = true;
                        }
                    } else if (rc != CLI_E_INTERRUPTED) {
                        cli_stdin_pump_stop(&stdin_pump);
                        http_send_exec_kill(cli, task_id);
                        return rc;
                    }
                } else {
                    rc = http_send_stdin_chunk(cli, task_id, NULL, 0u, true,
                                               stdin_timeout_ms, &remote_closed, err);
                    if (rc == CLI_OK) {
                        stdin_eof_sent = true;
                        cli_stdin_pump_stop(&stdin_pump);
                    } else if (rc != CLI_E_INTERRUPTED) {
                        cli_stdin_pump_stop(&stdin_pump);
                        http_send_exec_kill(cli, task_id);
                        return rc;
                    }
                }
            }
        }

        if (cli_sigint_pending() && !kill_sent) {
            cli_stdin_pump_stop(&stdin_pump);
            http_send_exec_kill(cli, task_id);
            kill_sent = true;
            kill_deadline_ms = pal_time_ms() + CLI_KILL_WAIT_MS;
        }

        now_ms = pal_time_ms();
        if (kill_sent) {
            if (now_ms >= kill_deadline_ms) {
                cli_stdin_pump_stop(&stdin_pump);
                fill_sigint_killed_result(out_res, task_id, start_ms, now_ms);
                return CLI_OK;
            }
            fetch_timeout_ms = (uint32_t) (kill_deadline_ms - now_ms);
        } else if (now_ms >= deadline_ms) {
            cli_stdin_pump_stop(&stdin_pump);
            set_cli_err(err, OPSLET_ERR_TIMEOUT, "command execution timed out");
            return CLI_E_TIMEOUT;
        } else {
            uint64_t rem = deadline_ms - now_ms;
            fetch_timeout_ms = (rem < (uint64_t) cli->timeout_ms)
                                   ? (uint32_t) rem
                                   : cli->timeout_ms;
        }
        if (fetch_timeout_ms == 0u) {
            fetch_timeout_ms = 1u;
        }

        rc = cli_task_log_fetch_timeout(cli, task_id, offset, 32768u, fetch_timeout_ms,
                                        !kill_sent, &log_env, err);
        if (rc != CLI_OK) {
            if (rc == CLI_E_INTERRUPTED && !kill_sent) {
                continue;
            }
            if (kill_sent && (rc == CLI_E_TIMEOUT || pal_time_ms() >= kill_deadline_ms)) {
                cli_stdin_pump_stop(&stdin_pump);
                fill_sigint_killed_result(out_res, task_id, start_ms, pal_time_ms());
                return CLI_OK;
            }
            cli_stdin_pump_stop(&stdin_pump);
            return rc;
        }

        if (log_env.raw_data_json != NULL) {
            (void) opslet_json_get_u64(log_env.raw_data_json, log_env.raw_data_len,
                                       "next_offset", &next_off);
            (void) opslet_json_get_bool(log_env.raw_data_json, log_env.raw_data_len, "eof", &eof);
            (void) opslet_json_get_int(log_env.raw_data_json, log_env.raw_data_len,
                                       "exit_code", &exit_code);
            (void) opslet_json_get_str_alloc(log_env.raw_data_json, log_env.raw_data_len,
                                             "data", &chunk, &chunk_len);
        }
        opslet_envelope_free(&log_env);

        if (chunk != NULL && chunk_len > 0u) {
            if (req->on_stdout != NULL) {
                req->on_stdout((const uint8_t *) chunk, chunk_len, req->cb_ctx);
            }
            poll_ms = 40u;
        } else if (poll_ms < 200u) {
            poll_ms += 20u;
        }
        free(chunk);

        if (next_off > offset) {
            offset = next_off;
        }

        if (eof) {
            cli_stdin_pump_stop(&stdin_pump);
            out_res->duration_ms = pal_time_ms() - start_ms;
            opslet_snprintf(out_res->task_id, sizeof(out_res->task_id), "%s", task_id);
            out_res->exit_code = exit_code;
            opslet_snprintf(out_res->reason, sizeof(out_res->reason), "%s",
                     kill_sent ? "killed" : "ok");
            http_fetch_exec_status(cli, task_id, &out_res->exit_code,
                                   out_res->reason, sizeof(out_res->reason));
            out_res->killed_by_sigint = kill_sent;
            return CLI_OK;
        }

        now_ms = pal_time_ms();
        if (kill_sent && now_ms >= kill_deadline_ms) {
            cli_stdin_pump_stop(&stdin_pump);
            fill_sigint_killed_result(out_res, task_id, start_ms, now_ms);
            return CLI_OK;
        }
        if (!kill_sent && now_ms >= deadline_ms) {
            cli_stdin_pump_stop(&stdin_pump);
            set_cli_err(err, OPSLET_ERR_TIMEOUT, "command execution timed out");
            return CLI_E_TIMEOUT;
        }

        if (!sent_stdin) {
            uint32_t wait_ms = (!stdin_eof_sent || kill_sent) ? 20u : poll_ms;
            if (!stdin_eof_sent && !kill_sent) {
                cli_stdin_pump_wait(&stdin_pump, wait_ms);
            } else {
                mg_mgr_poll(&cli->mgr, (int) wait_ms);
            }
        }
    }
}

/* Run remote command/script in sync (--no-stream) or streaming mode,
 * using MQTT when configured or preferring WS streaming under --proto auto
 * with HTTP log-poll fallback. */
int cli_exec_run(cli_client_t *cli, const cli_exec_req_t *req,
                 cli_exec_result_t *out_res, cli_err_t *err) {
    memset(out_res, 0, sizeof(*out_res));

    if (req->script != NULL && req->script_len > 0u &&
        memchr(req->script, '\0', req->script_len) != NULL) {
        set_cli_err(err, OPSLET_ERR_BAD_REQUEST,
                    "script contains NUL byte; binary script payload is not supported");
        return CLI_E_PROTO;
    }

    /* Synchronous --no-stream mode */
    if (req->no_stream) {
        char *sync_in = NULL;
        size_t sync_in_len = 0u;
        char *data_json;
        opslet_envelope_t env;
        uint64_t start_ms;
        int rc;

        if (req->use_stdin) {
            bool interrupted = false;
            sync_in = read_all_stdin(&sync_in_len, &interrupted, err);
            if (sync_in == NULL) {
                return interrupted ? CLI_E_INTERRUPTED : CLI_E_IO;
            }
            if (sync_in_len > 0u && memchr(sync_in, '\0', sync_in_len) != NULL) {
                free(sync_in);
                set_cli_err(err, OPSLET_ERR_BAD_REQUEST,
                            cli->proto == CLI_PROTO_MQTT
                                ? "binary stdin requires streaming MQTT (remove --no-stream)"
                                : "binary stdin requires streaming WebSocket (remove --no-stream)");
                return CLI_E_PROTO;
            }
        }
        data_json = build_exec_run_data(req, false, sync_in, sync_in_len);
        free(sync_in);
        if (data_json == NULL) {
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
            return CLI_E_PROTO;
        }

        start_ms = pal_time_ms();
        rc = cli_rpc_call(cli, "exec.run", data_json, req->timeout_ms + 3000u, &env, err);
        free(data_json);
        if (rc != CLI_OK) {
            return rc;
        }

        if (env.raw_data_json != NULL) {
            char *out_s = NULL;
            size_t out_l = 0u;
            char *err_s = NULL;
            size_t err_l = 0u;

            (void) opslet_json_get_str(env.raw_data_json, env.raw_data_len, "task_id",
                                       out_res->task_id, sizeof(out_res->task_id));
            (void) opslet_json_get_int(env.raw_data_json, env.raw_data_len, "exit_code",
                                       &out_res->exit_code);
            if (opslet_json_get_str(env.raw_data_json, env.raw_data_len, "reason",
                                    out_res->reason, sizeof(out_res->reason)) != OPSLET_OK) {
                opslet_snprintf(out_res->reason, sizeof(out_res->reason), "%s", "ok");
            }
            (void) opslet_json_get_bool(env.raw_data_json, env.raw_data_len, "truncated",
                                        &out_res->truncated);

            if (opslet_json_get_str_alloc(env.raw_data_json, env.raw_data_len, "stdout",
                                          &out_s, &out_l) == OPSLET_OK &&
                out_s != NULL && out_l > 0u && req->on_stdout != NULL) {
                req->on_stdout((const uint8_t *) out_s, out_l, req->cb_ctx);
            }
            if (opslet_json_get_str_alloc(env.raw_data_json, env.raw_data_len, "stderr",
                                          &err_s, &err_l) == OPSLET_OK &&
                err_s != NULL && err_l > 0u && req->on_stderr != NULL) {
                req->on_stderr((const uint8_t *) err_s, err_l, req->cb_ctx);
            }
            free(out_s);
            free(err_s);
        }
        out_res->duration_ms = pal_time_ms() - start_ms;
        opslet_envelope_free(&env);
        return CLI_OK;
    }

    /* Streaming mode: MQTT/WS direct, or auto prefers WS with HTTP polling fallback */
    if (cli->proto == CLI_PROTO_WS || cli->proto == CLI_PROTO_MQTT ||
        (cli->proto == CLI_PROTO_AUTO && (cli->host_is_ws || !cli->ws_unavailable))) {
        int rc = exec_run_ws(cli, req, out_res, err);
        if (rc == CLI_INTERNAL_FALLBACK_HTTP && cli->proto == CLI_PROTO_AUTO && !cli->host_is_ws) {
            cli->ws_unavailable = true;
            return exec_run_http_stream(cli, req, out_res, err);
        }
        return (rc == CLI_INTERNAL_FALLBACK_HTTP) ? CLI_E_NET : rc;
    }

    {
        int rc = exec_run_http_stream(cli, req, out_res, err);
        if (rc == CLI_INTERNAL_FALLBACK_WS && cli->proto == CLI_PROTO_AUTO) {
            cli->http_unavailable = true;
            rc = exec_run_ws(cli, req, out_res, err);
        }
        return (rc == CLI_INTERNAL_FALLBACK_WS || rc == CLI_INTERNAL_FALLBACK_HTTP) ? CLI_E_NET : rc;
    }
}

