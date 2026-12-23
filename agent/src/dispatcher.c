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

#include "dispatcher.h"

#include "opslet/config_defs.h"
#include "opslet/log.h"
#include "opslet/pal.h"
#include "opslet/protocol.h"
#include "transport/transport_mgr.h"

#if OPSLET_ENABLE_EXEC
#include "exec/exec_mgr.h"
#endif
#if OPSLET_ENABLE_FILE_XFER
#include "file/file_xfer.h"
#endif

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const opslet_config_t   *cfg;
    pal_sysinfo_t            sysinfo;
    uint64_t                 start_time_ms;
    uint32_t                 next_stream_id;
    uint64_t                 next_event_id;
    opslet_sec_nonce_cache_t http_nonce_cache;
} dispatcher_state_t;

static dispatcher_state_t g_disp;

int dispatcher_init(const opslet_config_t *cfg) {
    memset(&g_disp, 0, sizeof(g_disp));
    g_disp.cfg = cfg;
    g_disp.start_time_ms = pal_time_ms();
    g_disp.next_stream_id = 1000u;
    g_disp.next_event_id = 0u;
    opslet_sec_nonce_cache_init(&g_disp.http_nonce_cache);
    if (pal_get_sysinfo(&g_disp.sysinfo) != 0) {
        memset(&g_disp.sysinfo, 0, sizeof(g_disp.sysinfo));
        snprintf(g_disp.sysinfo.hostname, sizeof(g_disp.sysinfo.hostname), "%s", "unknown");
#if defined(_WIN32)
        snprintf(g_disp.sysinfo.os, sizeof(g_disp.sysinfo.os), "%s", "windows");
#elif defined(__linux__)
        snprintf(g_disp.sysinfo.os, sizeof(g_disp.sysinfo.os), "%s", "linux");
#elif defined(__APPLE__)
        snprintf(g_disp.sysinfo.os, sizeof(g_disp.sysinfo.os), "%s", "darwin");
#else
        snprintf(g_disp.sysinfo.os, sizeof(g_disp.sysinfo.os), "%s", "posix");
#endif
        snprintf(g_disp.sysinfo.arch, sizeof(g_disp.sysinfo.arch), "%s", "unknown");
    }
    return 0;
}

void dispatcher_shutdown(void) {
    memset(&g_disp, 0, sizeof(g_disp));
}

const opslet_config_t *dispatcher_config(void) {
    return g_disp.cfg;
}

uint32_t dispatcher_next_stream_id(void) {
    g_disp.next_stream_id++;
    if (g_disp.next_stream_id == 0u) {
        g_disp.next_stream_id = 1u;
    }
    return g_disp.next_stream_id;
}

void dispatcher_next_event_id(char *out_buf, size_t cap) {
    g_disp.next_event_id++;
    snprintf(out_buf, cap, "ev-%llu", (unsigned long long) g_disp.next_event_id);
}

uint32_t dispatcher_active_tasks(void) {
#if OPSLET_ENABLE_EXEC
    return exec_mgr_active_count();
#else
    return 0u;
#endif
}

uint32_t dispatcher_active_xfers(void) {
#if OPSLET_ENABLE_FILE_XFER
    return file_xfer_active_count();
#else
    return 0u;
#endif
}

static bool parse_strict_http_u64(const char *s, size_t len, uint64_t *out) {
    size_t i = 0u;
    uint64_t val = 0u;
    if (s == NULL || len == 0u) {
        return false;
    }
    while (i < len && (s[i] == ' ' || s[i] == '\t')) {
        i++;
    }
    if (i >= len || !isdigit((unsigned char) s[i])) {
        return false;
    }
    while (i < len && isdigit((unsigned char) s[i])) {
        uint64_t d = (uint64_t) (s[i] - '0');
        if (val > (UINT64_MAX - d) / 10ULL) {
            return false;
        }
        val = val * 10ULL + d;
        i++;
    }
    while (i < len && (s[i] == ' ' || s[i] == '\t')) {
        i++;
    }
    if (i != len) {
        return false;
    }
    *out = val;
    return true;
}

int dispatcher_validate_http_headers(const struct mg_http_message *hm,
                                     bool *out_has_cl, uint64_t *out_cl,
                                     bool *out_has_te, bool *out_is_chunked) {
    size_t i;
    size_t cl_count = 0u;
    size_t te_count = 0u;
    struct mg_str cl_val = {NULL, 0u};
    struct mg_str te_val = {NULL, 0u};
    uint64_t parsed_cl = 0u;

    if (out_has_cl != NULL) *out_has_cl = false;
    if (out_cl != NULL) *out_cl = 0u;
    if (out_has_te != NULL) *out_has_te = false;
    if (out_is_chunked != NULL) *out_is_chunked = false;

    if (hm == NULL) {
        return 400;
    }

    for (i = 0u; i < MG_MAX_HTTP_HEADERS; i++) {
        if (hm->headers[i].name.len == 0u) {
            break;
        }
        if (mg_strcasecmp(hm->headers[i].name, mg_str("Content-Length")) == 0) {
            cl_count++;
            cl_val = hm->headers[i].value;
        } else if (mg_strcasecmp(hm->headers[i].name, mg_str("Transfer-Encoding")) == 0) {
            te_count++;
            te_val = hm->headers[i].value;
        }
    }

    if (i == MG_MAX_HTTP_HEADERS) {
        return 431;
    }
    if (cl_count > 1u || te_count > 1u || (cl_count > 0u && te_count > 0u)) {
        return 400;
    }
    if (te_count == 1u) {
        if (mg_strcasecmp(te_val, mg_str("chunked")) != 0) {
            return 400;
        }
        if (out_has_te != NULL) *out_has_te = true;
        if (out_is_chunked != NULL) *out_is_chunked = true;
    } else if (cl_count == 1u) {
        if (!parse_strict_http_u64(cl_val.buf, cl_val.len, &parsed_cl)) {
            return 400;
        }
        if (out_has_cl != NULL) *out_has_cl = true;
        if (out_cl != NULL) *out_cl = parsed_cl;
    }
    return 0;
}

static int hex_digit_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

/* Decode a single URL query parameter without allowing %00 NUL injection or
 * partial/truncated values. Returns 0 if found, -1 if absent, -2 on error. */
int dispatcher_get_query_var(const struct mg_str *query, const char *name,
                             char *dst, size_t dst_cap, size_t *out_len) {
    struct mg_str v;
    size_t i = 0u;
    size_t j = 0u;

    if (out_len != NULL) {
        *out_len = 0u;
    }
    if (dst != NULL && dst_cap > 0u) {
        dst[0] = '\0';
    }
    if (query == NULL || name == NULL || dst == NULL || dst_cap == 0u) {
        return -2;
    }
    if (query->buf == NULL || query->len == 0u) {
        return -1;
    }

    v = mg_http_var(*query, mg_str(name));
    if (v.buf == NULL) {
        return -1;
    }

    while (i < v.len) {
        unsigned char ch;
        if (j + 1u >= dst_cap) {
            dst[0] = '\0';
            return -2; /* Truncated */
        }
        if (v.buf[i] == '%') {
            int hi;
            int lo;
            if (i + 2u >= v.len) {
                dst[0] = '\0';
                return -2; /* Incomplete escape */
            }
            hi = hex_digit_val(v.buf[i + 1u]);
            lo = hex_digit_val(v.buf[i + 2u]);
            if (hi < 0 || lo < 0) {
                dst[0] = '\0';
                return -2; /* Invalid hex */
            }
            ch = (unsigned char) ((hi << 4) | lo);
            if (ch == 0u) {
                dst[0] = '\0';
                return -2; /* Reject %00 NUL byte injection */
            }
            dst[j++] = (char) ch;
            i += 3u;
        } else if (v.buf[i] == '+') {
            dst[j++] = ' ';
            i++;
        } else {
            if (v.buf[i] == '\0') {
                dst[0] = '\0';
                return -2;
            }
            dst[j++] = v.buf[i];
            i++;
        }
    }

    dst[j] = '\0';
    if (out_len != NULL) {
        *out_len = j;
    }
    return 0;
}

/* Verify incoming HTTP request HMAC, timestamp window, nonce replay, and
 * optionally body SHA-256 (skipped for streaming PUT /v1/file). */
opslet_sec_http_rc_t dispatcher_verify_http_req(const struct mg_http_message *hm,
                                                bool check_body,
                                                opslet_sec_http_req_ctx_t *out_ctx) {
    struct mg_str *h_auth;
    struct mg_str *h_ts;
    struct mg_str *h_nonce;
    struct mg_str *h_sha;
    char body_sha[65];
    const char *body_sha_ptr = NULL;

    if (out_ctx != NULL) {
        memset(out_ctx, 0, sizeof(*out_ctx));
    }
    if (g_disp.cfg == NULL) {
        return OPSLET_SEC_HTTP_ERR_FORMAT;
    }
    if (hm == NULL) {
        return OPSLET_SEC_HTTP_ERR_FORMAT;
    }

    h_auth = mg_http_get_header((struct mg_http_message *) hm, "Authorization");
    h_ts = mg_http_get_header((struct mg_http_message *) hm, "X-Opslet-Ts");
    h_nonce = mg_http_get_header((struct mg_http_message *) hm, "X-Opslet-Nonce");
    h_sha = mg_http_get_header((struct mg_http_message *) hm, "X-Opslet-Content-Sha256");

    if (check_body) {
        if (hm->body.len == 0u) {
            body_sha_ptr = OPSLET_SEC_EMPTY_SHA256_HEX;
        } else {
            opslet_sec_sha256_hex(hm->body.buf, hm->body.len, body_sha);
            body_sha_ptr = body_sha;
        }
    }

    return opslet_sec_http_verify_req_ex(
        g_disp.cfg->token, strlen(g_disp.cfg->token),
        g_disp.cfg->encrypt,
        hm->method.buf, hm->method.len,
        hm->uri.buf, hm->uri.len,
        hm->query.buf, hm->query.len,
        "", 0u,
        h_auth != NULL ? h_auth->buf : NULL, h_auth != NULL ? h_auth->len : 0u,
        h_ts != NULL ? h_ts->buf : NULL, h_ts != NULL ? h_ts->len : 0u,
        h_nonce != NULL ? h_nonce->buf : NULL, h_nonce != NULL ? h_nonce->len : 0u,
        h_sha != NULL ? h_sha->buf : NULL, h_sha != NULL ? h_sha->len : 0u,
        body_sha_ptr,
        pal_wall_time_ms(),
        pal_time_ms(),
        &g_disp.http_nonce_cache,
        "direct",
        out_ctx);
}

int dispatcher_sign_http_resp_ex(int http_status,
                                 const opslet_sec_http_req_ctx_t *req_ctx,
                                 const char *body, size_t body_len,
                                 const char *body_sha256_hex,
                                 bool include_server_ts,
                                 const char *preset_resp_nonce_hex,
                                 char out_resp_nonce_hex[33],
                                 char *out_hdrs, size_t out_cap) {
    char computed_sha[65];
    const char *sha_use;

    if (out_hdrs == NULL || out_cap == 0u) {
        return -1;
    }
    out_hdrs[0] = '\0';
    if (g_disp.cfg == NULL || req_ctx == NULL || req_ctx->req_nonce[0] == '\0') {
        return 0;
    }
    if (body_sha256_hex != NULL && body_sha256_hex[0] != '\0') {
        sha_use = body_sha256_hex;
    } else if (body == NULL || body_len == 0u) {
        sha_use = OPSLET_SEC_EMPTY_SHA256_HEX;
    } else {
        opslet_sec_sha256_hex(body, body_len, computed_sha);
        sha_use = computed_sha;
    }
    return opslet_sec_http_format_resp_headers_ex(
        g_disp.cfg->token, strlen(g_disp.cfg->token),
        http_status, req_ctx, sha_use,
        pal_wall_time_ms(), include_server_ts,
        preset_resp_nonce_hex, out_resp_nonce_hex,
        out_hdrs, out_cap);
}

int dispatcher_sign_http_resp(int http_status,
                              const opslet_sec_http_req_ctx_t *req_ctx,
                              const char *body, size_t body_len,
                              const char *body_sha256_hex,
                              bool include_server_ts,
                              char *out_hdrs, size_t out_cap) {
    return dispatcher_sign_http_resp_ex(http_status, req_ctx, body, body_len,
                                        body_sha256_hex, include_server_ts,
                                        NULL, NULL, out_hdrs, out_cap);
}

static void append_cap(opslet_jbuf_t *jb, bool *first, const char *cap) {
    if (!(*first)) {
        (void) opslet_jbuf_append_char(jb, ',');
    }
    *first = false;
    (void) opslet_jbuf_append_json_cstr(jb, cap);
}

char *dispatcher_build_hello_data(bool include_info_fields, size_t *out_len) {
    opslet_jbuf_t jb;
    bool first_cap = true;
    uint64_t now_ms = pal_time_ms();
    uint64_t uptime_sec = (now_ms >= g_disp.start_time_ms)
                              ? ((now_ms - g_disp.start_time_ms) / 1000ULL)
                              : 0ULL;

    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"node_id\":");
    (void) opslet_jbuf_append_json_cstr(&jb, g_disp.cfg != NULL ? g_disp.cfg->node_id : "");
    (void) opslet_jbuf_append_cstr(&jb, ",\"hostname\":");
    (void) opslet_jbuf_append_json_cstr(&jb, g_disp.sysinfo.hostname);
    (void) opslet_jbuf_append_cstr(&jb, ",\"os\":");
    (void) opslet_jbuf_append_json_cstr(&jb, g_disp.sysinfo.os);
    (void) opslet_jbuf_append_cstr(&jb, ",\"arch\":");
    (void) opslet_jbuf_append_json_cstr(&jb, g_disp.sysinfo.arch);
    (void) opslet_jbuf_append_cstr(&jb, ",\"version\":");
    (void) opslet_jbuf_append_json_cstr(&jb, OPSLET_VERSION);

    (void) opslet_jbuf_append_cstr(&jb, ",\"caps\":[");
#if OPSLET_ENABLE_EXEC
    append_cap(&jb, &first_cap, "exec");
#endif
#if OPSLET_ENABLE_FILE_XFER
    append_cap(&jb, &first_cap, "file");
#endif
    {
        uint32_t t = (g_disp.cfg != NULL) ? g_disp.cfg->transports : 0u;
#if OPSLET_ENABLE_HTTP_SERVER
        if ((t & OPSLET_TRANS_HTTP_SRV) != 0u) {
            append_cap(&jb, &first_cap, "http_srv");
        }
#endif
#if OPSLET_ENABLE_WS_SERVER
        if ((t & OPSLET_TRANS_WS_SRV) != 0u) {
            append_cap(&jb, &first_cap, "ws_srv");
        }
#endif
#if OPSLET_ENABLE_HTTP_CLIENT
        if ((t & OPSLET_TRANS_HTTP_CLI) != 0u) {
            append_cap(&jb, &first_cap, "http_cli");
        }
#endif
#if OPSLET_ENABLE_WS_CLIENT
        if ((t & OPSLET_TRANS_WS_CLI) != 0u) {
            append_cap(&jb, &first_cap, "ws_cli");
        }
#endif
#if OPSLET_ENABLE_MQTT
        if ((t & OPSLET_TRANS_MQTT) != 0u) {
            append_cap(&jb, &first_cap, "mqtt");
        }
#endif
    }
    (void) opslet_jbuf_append_cstr(&jb, "],\"limits\":{\"max_tasks\":");
    (void) opslet_jbuf_append_u64(&jb, g_disp.cfg != NULL ? g_disp.cfg->max_tasks : 4u);
    (void) opslet_jbuf_append_cstr(&jb, ",\"max_xfers\":");
    (void) opslet_jbuf_append_u64(&jb, g_disp.cfg != NULL ? g_disp.cfg->max_xfers : 2u);
    (void) opslet_jbuf_append_cstr(&jb, ",\"chunk_size\":65536,\"window\":");
    (void) opslet_jbuf_append_u64(&jb, g_disp.cfg != NULL ? g_disp.cfg->xfer_max_window : 16u);
    (void) opslet_jbuf_append_char(&jb, '}');

    if (include_info_fields) {
        char cwd_buf[1024];
        if (g_disp.cfg != NULL && g_disp.cfg->root_dir_real[0] != '\0') {
            snprintf(cwd_buf, sizeof(cwd_buf), "%s", g_disp.cfg->root_dir_real);
        } else if (pal_getcwd(cwd_buf, sizeof(cwd_buf)) != 0) {
            cwd_buf[0] = '\0';
        }
        (void) opslet_jbuf_append_cstr(&jb, ",\"uptime_sec\":");
        (void) opslet_jbuf_append_u64(&jb, uptime_sec);
        (void) opslet_jbuf_append_cstr(&jb, ",\"active_tasks\":");
        (void) opslet_jbuf_append_u64(&jb, dispatcher_active_tasks());
        (void) opslet_jbuf_append_cstr(&jb, ",\"active_xfers\":");
        (void) opslet_jbuf_append_u64(&jb, dispatcher_active_xfers());
        (void) opslet_jbuf_append_cstr(&jb, ",\"cwd\":");
        (void) opslet_jbuf_append_json_cstr(&jb, cwd_buf);
    }

    (void) opslet_jbuf_append_char(&jb, '}');
    return opslet_jbuf_detach(&jb, out_len);
}

char *dispatcher_build_hello_event(size_t *out_len) {
    char ev_id[32];
    char *data;
    char *env;

    dispatcher_next_event_id(ev_id, sizeof(ev_id));
    data = dispatcher_build_hello_data(false, NULL);
    if (data == NULL) {
        return NULL;
    }
    env = opslet_envelope_build_event(ev_id, "sys.hello", (int64_t) pal_wall_time_ms(),
                                      data, out_len);
    free(data);
    return env;
}

int dispatcher_send_resp_ok(uint64_t ch_id, const char *req_id, const char *op,
                            const char *data_json) {
    size_t len = 0;
    char *msg = opslet_envelope_build_resp_ok(req_id, op, (int64_t) pal_wall_time_ms(),
                                              data_json, &len);
    int rc;
    if (msg == NULL) {
        return -1;
    }
    rc = transport_mgr_send_ctrl(ch_id, msg, len);
    free(msg);
    return rc;
}

int dispatcher_send_resp_err(uint64_t ch_id, const char *req_id, const char *op,
                             int err_code, const char *err_msg) {
    size_t len = 0;
    const char *id_use = (req_id != NULL && req_id[0] != '\0') ? req_id : "-";
    const char *op_use = (op != NULL && op[0] != '\0') ? op : "sys.error";
    const char *msg_use = (err_msg != NULL && err_msg[0] != '\0')
                              ? err_msg
                              : opslet_err_name(err_code);
    char *msg;
    int rc;

    /* Internal failures are actionable; malformed client input is debug-only to
     * keep attacker-driven request floods from bloating logs. */
    if (err_code == OPSLET_ERR_INTERNAL_ERROR) {
        OPSLET_LOGW("dispatch", "internal error op=%s req_id=%s channel=%llu code=%d",
                    op_use, id_use, (unsigned long long) ch_id, err_code);
    } else {
        OPSLET_LOGD("dispatch", "error response op=%s req_id=%s channel=%llu code=%d",
                    op_use, id_use, (unsigned long long) ch_id, err_code);
    }

    msg = opslet_envelope_build_resp_err(id_use, op_use, (int64_t) pal_wall_time_ms(),
                                         err_code, msg_use, &len);
    if (msg == NULL) {
        return -1;
    }
    rc = transport_mgr_send_ctrl(ch_id, msg, len);
    free(msg);
    return rc;
}

int dispatcher_send_event(uint64_t ch_id, const char *op, const char *data_json) {
    char ev_id[32];
    size_t len = 0;
    char *msg;
    int rc;

    dispatcher_next_event_id(ev_id, sizeof(ev_id));
    msg = opslet_envelope_build_event(ev_id, op, (int64_t) pal_wall_time_ms(),
                                      data_json, &len);
    if (msg == NULL) {
        return -1;
    }
    rc = transport_mgr_send_ctrl(ch_id, msg, len);
    free(msg);
    return rc;
}

static void handle_sys_ping(uint64_t ch_id, const opslet_envelope_t *env) {
    opslet_jbuf_t jb;
    uint64_t now_ms = pal_time_ms();
    uint64_t uptime_sec = (now_ms >= g_disp.start_time_ms)
                              ? ((now_ms - g_disp.start_time_ms) / 1000ULL)
                              : 0ULL;
    char *data;

    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"uptime_sec\":");
    (void) opslet_jbuf_append_u64(&jb, uptime_sec);
    (void) opslet_jbuf_append_cstr(&jb, ",\"active_tasks\":");
    (void) opslet_jbuf_append_u64(&jb, dispatcher_active_tasks());
    (void) opslet_jbuf_append_cstr(&jb, ",\"active_xfers\":");
    (void) opslet_jbuf_append_u64(&jb, dispatcher_active_xfers());
    (void) opslet_jbuf_append_char(&jb, '}');

    data = opslet_jbuf_detach(&jb, NULL);
    if (data == NULL) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        return;
    }
    (void) dispatcher_send_resp_ok(ch_id, env->id, env->op, data);
    free(data);
}

static void handle_sys_info(uint64_t ch_id, const opslet_envelope_t *env) {
    char *data = dispatcher_build_hello_data(true, NULL);
    if (data == NULL) {
        (void) dispatcher_send_resp_err(ch_id, env->id, env->op,
                                        OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        return;
    }
    (void) dispatcher_send_resp_ok(ch_id, env->id, env->op, data);
    free(data);
}

/* Route a decoded JSON control envelope by type ("req" vs "event") and op
 * to the corresponding sys/exec/file subsystem handler. */
void dispatcher_handle_ctrl(uint64_t ch_id, const char *json, size_t len) {
    opslet_envelope_t env;
    int rc;

    if (json == NULL || len == 0u) {
        (void) dispatcher_send_resp_err(ch_id, "-", "sys.error",
                                        OPSLET_ERR_BAD_REQUEST, "empty control envelope");
        return;
    }

    rc = opslet_envelope_parse(json, len, &env);
    if (rc != OPSLET_OK) {
        (void) dispatcher_send_resp_err(ch_id, "-", "sys.error",
                                        OPSLET_ERR_BAD_REQUEST, "malformed control envelope");
        return;
    }

    if (strcmp(env.type, "event") == 0) {
        transport_channel_t *ch = transport_mgr_find_channel(ch_id);
        if (ch != NULL && ch->kind == TRANSPORT_CH_HTTP_SRV) {
            (void) dispatcher_send_resp_err(ch_id, env.id, env.op,
                                            OPSLET_ERR_BAD_REQUEST,
                                            "HTTP /v1/rpc requires type=req");
            opslet_envelope_free(&env);
            return;
        }
        if (strcmp(env.op, "file.abort") == 0) {
#if OPSLET_ENABLE_FILE_XFER
            file_xfer_handle_abort(ch_id, &env, false);
#endif
        } else if (strcmp(env.op, "file.seg.hash") == 0) {
#if OPSLET_ENABLE_FILE_XFER
            file_xfer_handle_seg_hash(ch_id, &env);
#endif
        } else if (strcmp(env.op, "file.seg.ack") == 0) {
#if OPSLET_ENABLE_FILE_XFER
            file_xfer_handle_seg_ack(ch_id, &env);
#endif
        }
        opslet_envelope_free(&env);
        return;
    }

    if (strcmp(env.type, "req") != 0) {
        transport_channel_t *ch = transport_mgr_find_channel(ch_id);
        if (ch != NULL && ch->kind == TRANSPORT_CH_HTTP_SRV) {
            (void) dispatcher_send_resp_err(ch_id, env.id, env.op,
                                            OPSLET_ERR_BAD_REQUEST,
                                            "HTTP /v1/rpc requires type=req");
        }
        /* Ignore resp messages on streaming links (e.g. ping responses) */
        opslet_envelope_free(&env);
        return;
    }

    OPSLET_LOGD("dispatch", "req op=%s req_id=%s channel=%llu",
                env.op, env.id, (unsigned long long) ch_id);

    if (strcmp(env.op, "sys.ping") == 0) {
        handle_sys_ping(ch_id, &env);
    } else if (strcmp(env.op, "sys.info") == 0) {
        handle_sys_info(ch_id, &env);
    } else if (strcmp(env.op, "exec.run") == 0) {
#if OPSLET_ENABLE_EXEC
        exec_mgr_handle_run(ch_id, &env);
#else
        (void) dispatcher_send_resp_err(ch_id, env.id, env.op,
                                        OPSLET_ERR_NOT_SUPPORTED, "exec module disabled");
#endif
    } else if (strcmp(env.op, "exec.stdin") == 0) {
#if OPSLET_ENABLE_EXEC
        exec_mgr_handle_stdin_ctrl(ch_id, &env);
#else
        (void) dispatcher_send_resp_err(ch_id, env.id, env.op,
                                        OPSLET_ERR_NOT_SUPPORTED, "exec module disabled");
#endif
    } else if (strcmp(env.op, "exec.kill") == 0) {
#if OPSLET_ENABLE_EXEC
        exec_mgr_handle_kill(ch_id, &env);
#else
        (void) dispatcher_send_resp_err(ch_id, env.id, env.op,
                                        OPSLET_ERR_NOT_SUPPORTED, "exec module disabled");
#endif
    } else if (strcmp(env.op, "exec.status") == 0) {
#if OPSLET_ENABLE_EXEC
        exec_mgr_handle_status(ch_id, &env);
#else
        (void) dispatcher_send_resp_err(ch_id, env.id, env.op,
                                        OPSLET_ERR_NOT_SUPPORTED, "exec module disabled");
#endif
    } else if (strcmp(env.op, "exec.log") == 0) {
#if OPSLET_ENABLE_EXEC
        exec_mgr_handle_log(ch_id, &env);
#else
        (void) dispatcher_send_resp_err(ch_id, env.id, env.op,
                                        OPSLET_ERR_NOT_SUPPORTED, "exec module disabled");
#endif
    } else if (strcmp(env.op, "file.put.init") == 0) {
#if OPSLET_ENABLE_FILE_XFER
        file_xfer_handle_put_init(ch_id, &env);
#else
        (void) dispatcher_send_resp_err(ch_id, env.id, env.op,
                                        OPSLET_ERR_NOT_SUPPORTED, "file module disabled");
#endif
    } else if (strcmp(env.op, "file.get.init") == 0) {
#if OPSLET_ENABLE_FILE_XFER
        file_xfer_handle_get_init(ch_id, &env);
#else
        (void) dispatcher_send_resp_err(ch_id, env.id, env.op,
                                        OPSLET_ERR_NOT_SUPPORTED, "file module disabled");
#endif
    } else if (strcmp(env.op, "file.abort") == 0) {
#if OPSLET_ENABLE_FILE_XFER
        file_xfer_handle_abort(ch_id, &env, true);
#else
        (void) dispatcher_send_resp_err(ch_id, env.id, env.op,
                                        OPSLET_ERR_NOT_SUPPORTED, "file module disabled");
#endif
    } else {
        (void) dispatcher_send_resp_err(ch_id, env.id, env.op,
                                        OPSLET_ERR_NOT_FOUND, "unknown op");
    }

    opslet_envelope_free(&env);
}

/* Route a 16B+payload binary stream frame (stdin, file chunk, or file ack). */
void dispatcher_handle_frame(uint64_t ch_id, const uint8_t *buf, size_t len) {
    opslet_frame_view_t frame;

    if (opslet_frame_decode_one(buf, len, &frame) != OPSLET_OK) {
        return;
    }

    switch (frame.hdr.kind) {
        case OPSLET_KIND_STDIN:
#if OPSLET_ENABLE_EXEC
            exec_mgr_handle_stdin_frame(ch_id, &frame);
#endif
            break;
        case OPSLET_KIND_FILE_CHUNK:
#if OPSLET_ENABLE_FILE_XFER
            file_xfer_handle_chunk_frame(ch_id, &frame);
#endif
            break;
        case OPSLET_KIND_FILE_ACK:
#if OPSLET_ENABLE_FILE_XFER
            file_xfer_handle_ack_frame(ch_id, &frame);
#endif
            break;
        default:
            break;
    }
    (void) ch_id;
}
