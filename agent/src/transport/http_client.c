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
#include "opslet/fmt.h"
#include "opslet/config_defs.h"
#include "opslet/log.h"
#include "opslet/dns.h"
#include "opslet/hash.h"
#include "opslet/http_chunk.h"
#include "opslet/pal.h"
#include "opslet/protocol.h"
#include "opslet/sec.h"
#include "opslet/util.h"
#include "transport/transport_mgr.h"

#if OPSLET_ENABLE_FILE_XFER
#include "file/file_xfer.h"
#endif

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HTTP_CLI_REPLY_QUEUE_CAP 64u
#define HTTP_CLI_FRAME_FLUSH_SZ  16384u
#define HTTP_CLI_FRAME_FLUSH_MS  200ULL
#define HTTP_CLI_ACTIVE_POLL_MS  500ULL
#define HTTP_CLI_PULL_RANGE_DEF  524288u
#define HTTP_CLI_PULL_QUEUE_CAP  8u
#define HTTP_CLI_RETRY_MIN_MS    1000ULL
#define HTTP_CLI_RETRY_MAX_MS    30000ULL
#define HTTP_CLI_POLL_TIMEOUT_MS 35000ULL
#define HTTP_CLI_REQ_TIMEOUT_MS  30000ULL
#define HTTP_CLI_KEEPALIVE_MS    15000ULL
#define HTTP_CLI_DNS_TTL_MS      30000ULL
#define HTTP_CLI_FRAMES_MAX_RETRIES 3u
#define HTTP_CLI_PULL_MAX_RETRIES   3u

typedef struct {
    char *json;
    size_t len;
} reply_item_t;

typedef struct {
    bool                        active;
    char                        xfer_id[32];
    uint32_t                    stream_id;
    uint64_t                    expected_size;
    uint32_t                    chunk_size;
    uint64_t                    offset;
    uint64_t                    slice_start_offset;
    uint64_t                    total_size;
    bool                        has_total;
    bool                        has_mtime;
    uint64_t                    file_mtime_ms;
    bool                        full_stream;
    bool                        use_length;
    bool                        is_chunked;
    bool                        peer_wants_close;
    opslet_http_chunk_decoder_t chunk_dec;
    uint64_t                    resp_len;
    uint64_t                    resp_received;
    uint64_t                    slice_expected_len;
    int                         http_status;
    bool                        headers_done;
    bool                        skew_retried;
    bool                        retry_pending;
    bool                        net_err;
    bool                        size_err;
    bool                        slice_len_err;
    uint8_t                     slice_retries;
    char                        req_nonce[33];
    char                        req_path[640];
    char                        expected_chunk_sha[65];
    opslet_sha256_t             chunk_sha_ctx;
    bool                        crypto_active;
    opslet_chacha20_ctx_t       chacha;
} file_pull_job_t;

typedef struct {
    struct mg_mgr         *mgr;
    const opslet_config_t *cfg;
    int64_t                clock_offset_ms;
    char                   base_url[512];
    char                   connect_base_url[576];
    bool                   use_host_dns;
    bool                   dns_ready;
    uint64_t               dns_expire_ms;
    uint64_t               dns_retry_ms;
    opslet_dns_req_t      *dns_req;
    transport_channel_t    ch;

    /* Poll state */
    struct mg_connection  *poll_conn;
    char                  *poll_req_body;
    size_t                 poll_req_len;
    char                   poll_req_nonce[33];
    char                   poll_req_path[640];
    bool                   poll_skew_retried;
    uint32_t               idle_interval_ms;
    uint64_t               next_poll_ms;
    uint64_t               poll_backoff_ms;
    uint64_t               poll_last_ms;

    /* Reply queue */
    struct mg_connection  *reply_conn;
    reply_item_t           reply_q[HTTP_CLI_REPLY_QUEUE_CAP];
    size_t                 reply_count;
    size_t                 reply_inflight;
    char                  *reply_req_body;
    size_t                 reply_req_len;
    char                   reply_req_nonce[33];
    char                   reply_req_path[640];
    bool                   reply_skew_retried;
    uint64_t               next_reply_ms;
    uint64_t               reply_backoff_ms;
    uint64_t               reply_last_ms;

    /* Frames queue (stdout/stderr + reverse HTTP file GET batches) */
    struct mg_connection  *frames_conn;
    bool                   frames_idle;
    bool                   frames_reused;
    uint64_t               frames_idle_since_ms;
    uint8_t               *frames_buf;
    size_t                 frames_len;
    size_t                 frames_cap;
    uint64_t               frames_first_ms;
    bool                   frames_force_flush;

    uint8_t               *frames_inflight;
    size_t                 frames_inflight_len;
    char                   frames_req_nonce[33];
    char                   frames_req_path[640];
    bool                   frames_skew_retried;
    bool                   frames_inflight_is_file;
    char                   frames_inflight_xfer_id[32];
    uint32_t               frames_inflight_stream;
    uint32_t               frames_inflight_last_seq;
    bool                   frames_inflight_eof;
    bool                   frames_handled;
    uint8_t                frames_retries;
    uint64_t               next_frames_ms;
    uint64_t               frames_last_ms;

    /* Reverse HTTP file PUT pull queue */
    struct mg_connection  *pull_conn;
    mg_event_handler_t     pull_http_pfn;
    bool                   pull_idle;
    bool                   pull_reused;
    uint64_t               pull_idle_since_ms;
    char                   pull_conn_xfer_id[32];
    file_pull_job_t        pull_q[HTTP_CLI_PULL_QUEUE_CAP];
    size_t                 pull_count;
    uint64_t               next_pull_ms;
    uint64_t               pull_last_ms;
    bool                   draining;
    bool                   shutting_down;
} http_client_state_t;

static http_client_state_t g_hc;
#if OPSLET_ENABLE_FILE_XFER
static uint8_t s_pull_dec_buf[16384];
#endif

static void build_endpoint_url(const char *suffix, char *out, size_t cap) {
    opslet_snprintf(out, cap, "%s%s", g_hc.base_url, suffix);
}

static void build_connect_url(const char *suffix, char *out, size_t cap) {
    opslet_snprintf(out, cap, "%s%s",
             g_hc.connect_base_url[0] != '\0' ? g_hc.connect_base_url : g_hc.base_url,
             suffix);
}

static void http_cli_invalidate_dns(void) {
    if (g_hc.use_host_dns) {
        g_hc.dns_ready = false;
        g_hc.dns_expire_ms = 0u;
    }
}

/* Format HTTP request head and sign canonical request headers (using
 * clock_offset_ms calibrated from any prior 401 X-Opslet-Server-Ts).
 * Returns false (closing connection) if signing fails. */
static bool http_resp_wants_close(const struct mg_http_message *hm) {
    struct mg_str *conn;
    if (hm == NULL) {
        return true;
    }
    conn = mg_http_get_header((struct mg_http_message *) hm, "Connection");
    if (conn != NULL) {
        if (mg_strcasecmp(*conn, mg_str("close")) == 0) {
            return true;
        }
        if (mg_strcasecmp(*conn, mg_str("keep-alive")) == 0) {
            return false;
        }
    }
    if (hm->proto.len >= 8u && memcmp(hm->proto.buf, "HTTP/1.0", 8u) == 0) {
        return true;
    }
    return false;
}

static bool write_http_request(struct mg_connection *c, const char *method,
                               const char *full_url, const char *content_type,
                               const void *body, size_t content_len,
                               const char *extra_hdrs, bool keep_alive,
                               char out_req_nonce[33],
                               char *out_req_path, size_t out_req_path_cap) {
    char host_hdr[300];
    struct mg_str host = (opslet_url_host_header(full_url, host_hdr, sizeof(host_hdr)) == 0)
                             ? mg_str(host_hdr)
                             : mg_url_host(full_url);
    const char *uri = mg_url_uri(full_url);
    const char *path = NULL;
    size_t path_len = 0u;
    char auth_hdrs[512];
    bool enc = (g_hc.cfg != NULL && g_hc.cfg->encrypt);
    const void *wire_body = body;
    uint8_t *enc_buf = NULL;
    char preset_nonce[33];
    const char *preset_nonce_ptr = NULL;
    const char *wire_ct = content_type;

    auth_hdrs[0] = '\0';
    preset_nonce[0] = '\0';
    opslet_sec_http_split_uri(uri, &path, &path_len, NULL, NULL);
    if (out_req_path != NULL && out_req_path_cap > 0u) {
        size_t clen = (path_len < out_req_path_cap - 1u) ? path_len : (out_req_path_cap - 1u);
        memcpy(out_req_path, path, clen);
        out_req_path[clen] = '\0';
    }
    if (out_req_nonce != NULL) {
        out_req_nonce[0] = '\0';
    }

    if (g_hc.cfg == NULL) {
        c->is_closing = 1;
        return false;
    }

    if (enc && body != NULL && content_len > 0u) {
        uint8_t key[OPSLET_SEC_KEY_SIZE];
        uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE];
        opslet_chacha20_ctx_t chacha;

        if (opslet_sec_gen_nonce_hex(preset_nonce) != 0 ||
            opslet_sec_http_derive_req_key(
                g_hc.cfg->token, strlen(g_hc.cfg->token),
                g_hc.cfg->node_id, strlen(g_hc.cfg->node_id),
                preset_nonce, key, nonce) != 0) {
            c->is_closing = 1;
            return false;
        }
        enc_buf = (uint8_t *) malloc(content_len);
        if (enc_buf == NULL) {
            opslet_sec_wipe(key, sizeof(key));
            opslet_sec_wipe(nonce, sizeof(nonce));
            c->is_closing = 1;
            return false;
        }
        opslet_chacha20_init(&chacha, key, nonce, 0u);
        opslet_sec_wipe(key, sizeof(key));
        opslet_sec_wipe(nonce, sizeof(nonce));
        if (opslet_chacha20_update(&chacha, (const uint8_t *) body, enc_buf, content_len) != 0) {
            opslet_chacha20_wipe(&chacha);
            free(enc_buf);
            c->is_closing = 1;
            return false;
        }
        opslet_chacha20_wipe(&chacha);
        wire_body = enc_buf;
        preset_nonce_ptr = preset_nonce;
        wire_ct = "application/octet-stream";
    }

    if (!opslet_sec_http_build_client_req_headers_ex(
            g_hc.cfg->token, g_hc.cfg->node_id, enc, g_hc.clock_offset_ms,
            method, full_url, wire_body, content_len, NULL, preset_nonce_ptr,
            out_req_nonce, auth_hdrs, sizeof(auth_hdrs))) {
        free(enc_buf);
        c->is_closing = 1;
        return false;
    }

    mg_printf(c,
              "%s %s HTTP/1.1\r\n"
              "Host: %.*s\r\n"
              "%s",
              method, uri, (int) host.len, host.buf, auth_hdrs);
    if (wire_ct != NULL) {
        mg_printf(c, "Content-Type: %s\r\n", wire_ct);
    }
    if (strcmp(method, "POST") == 0 || strcmp(method, "PUT") == 0) {
        mg_printf(c, "Content-Length: %lu\r\n", (unsigned long) content_len);
    }
    if (extra_hdrs != NULL && extra_hdrs[0] != '\0') {
        mg_printf(c, "%s", extra_hdrs);
    }
    mg_printf(c, "Connection: %s\r\n\r\n", keep_alive ? "keep-alive" : "close");
    if (content_len > 0u && wire_body != NULL) {
        mg_send(c, wire_body, content_len);
    }
    free(enc_buf);
    return true;
}

/* Verify peer HTTP response signature and extract X-Opslet-Server-Ts on 401
 * to automatically calibrate clock_offset_ms when local wall clock drifts. */
static bool http_cli_verify_resp(struct mg_http_message *hm,
                                 const char *method,
                                 const char *path,
                                 const char *req_nonce,
                                 bool check_body,
                                 char out_expected_sha[65],
                                 char out_resp_nonce[33],
                                 bool *out_calibrated) {
    if (out_calibrated != NULL) {
        *out_calibrated = false;
    }
    if (out_expected_sha != NULL) {
        out_expected_sha[0] = '\0';
    }
    if (out_resp_nonce != NULL) {
        out_resp_nonce[0] = '\0';
    }
    if (g_hc.cfg == NULL) {
        return false;
    }
    return opslet_sec_http_verify_client_resp_ex(
        g_hc.cfg->token, g_hc.cfg->node_id, g_hc.cfg->encrypt,
        hm, method, path, req_nonce,
        check_body, out_expected_sha, out_resp_nonce,
        &g_hc.clock_offset_ms, out_calibrated);
}

/* =========================================================================
 * 1. Poll sub-client: POST /v1/agent/poll
 * ========================================================================= */

static int poll_msg_cb(const char *elem_json, size_t elem_len, size_t idx, void *user_data) {
    size_t *count = (size_t *) user_data;
    (void) idx;
    (*count)++;
    dispatcher_handle_ctrl(g_hc.ch.id, elem_json, elem_len);
    return 0;
}

static void http_cli_schedule_backoff(uint64_t now_ms, uint64_t *backoff_ms, uint64_t *next_ms) {
    if (*backoff_ms < HTTP_CLI_RETRY_MIN_MS) {
        *backoff_ms = HTTP_CLI_RETRY_MIN_MS;
    }
    *next_ms = now_ms + *backoff_ms;
    if (*backoff_ms < HTTP_CLI_RETRY_MAX_MS) {
        *backoff_ms *= 2ULL;
        if (*backoff_ms > HTTP_CLI_RETRY_MAX_MS) {
            *backoff_ms = HTTP_CLI_RETRY_MAX_MS;
        }
    }
}

static void poll_schedule_backoff(uint64_t now_ms) {
    http_cli_schedule_backoff(now_ms, &g_hc.poll_backoff_ms, &g_hc.next_poll_ms);
}

/* Configured console URL with any userinfo credentials masked. */
static const char *http_cli_url_redacted(void) {
    static char buf[576];
    opslet_log_redact_url(g_hc.cfg != NULL ? g_hc.cfg->console_url : NULL, buf, sizeof(buf));
    return buf;
}

/* Poll sub-client event handler: processes batched downstream control messages
 * and adjusts next poll cadence (fast during active tasks/xfers, backoff on err). */
static void poll_ev_handler(struct mg_connection *c, int ev, void *ev_data) {
    if ((g_hc.draining || g_hc.shutting_down) && ev != MG_EV_CLOSE) {
        c->is_closing = 1;
        return;
    }
    if (ev == MG_EV_CONNECT) {
        char url[640];
        g_hc.poll_last_ms = pal_time_ms();
        build_endpoint_url("/v1/agent/poll", url, sizeof(url));
        if (mg_url_is_ssl(url)) {
            if (transport_tls_init_conn(c, url, false) != 0 || c->is_closing) {
                c->is_closing = 1;
                return;
            }
        }
        if (!write_http_request(c, "POST", url, "application/json",
                                g_hc.poll_req_body, g_hc.poll_req_len, NULL, false,
                                g_hc.poll_req_nonce,
                                g_hc.poll_req_path, sizeof(g_hc.poll_req_path))) {
            return;
        }
    } else if (ev == MG_EV_READ || ev == MG_EV_WRITE) {
        g_hc.poll_last_ms = pal_time_ms();
    } else if (ev == MG_EV_HTTP_MSG) {
        struct mg_http_message *hm = (struct mg_http_message *) ev_data;
        int status = mg_http_status(hm);
        uint64_t now_ms = pal_time_ms();
        bool calibrated = false;
        char resp_nonce[33];
        bool sig_ok = http_cli_verify_resp(hm, "POST", g_hc.poll_req_path,
                                           g_hc.poll_req_nonce, true, NULL, resp_nonce, &calibrated);
        g_hc.poll_last_ms = now_ms;

        if (sig_ok && status == 200) {
            uint32_t srv_interval = 0u;
            size_t msg_count = 0u;
            const char *body_ptr = hm->body.buf;
            size_t body_len = hm->body.len;
            char *dec_buf = NULL;
            bool dec_ok = true;

            if (g_hc.cfg != NULL && g_hc.cfg->encrypt && body_len > 0u) {
                uint8_t key[OPSLET_SEC_KEY_SIZE];
                uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE];
                opslet_chacha20_ctx_t chacha;
                dec_ok = false;
                if (opslet_sec_http_derive_resp_key(
                        g_hc.cfg->token, strlen(g_hc.cfg->token),
                        g_hc.cfg->node_id, strlen(g_hc.cfg->node_id),
                        g_hc.poll_req_nonce, resp_nonce, key, nonce) == 0) {
                    dec_buf = (char *) malloc(body_len + 1u);
                    if (dec_buf != NULL) {
                        opslet_chacha20_init(&chacha, key, nonce, 0u);
                        if (opslet_chacha20_update(&chacha, (const uint8_t *) hm->body.buf,
                                                   (uint8_t *) dec_buf, body_len) == 0) {
                            dec_buf[body_len] = '\0';
                            body_ptr = dec_buf;
                            dec_ok = true;
                        }
                        opslet_chacha20_wipe(&chacha);
                    }
                    opslet_sec_wipe(key, sizeof(key));
                    opslet_sec_wipe(nonce, sizeof(nonce));
                }
            }
            if (!dec_ok) {
                free(dec_buf);
                g_hc.poll_skew_retried = false;
                poll_schedule_backoff(now_ms);
                c->is_closing = 1;
                return;
            }
            g_hc.poll_skew_retried = false;

            if (opslet_json_get_u32(body_ptr, body_len, "interval_ms",
                                    &srv_interval) == OPSLET_OK &&
                srv_interval >= 100u && srv_interval <= 86400000u) {
                g_hc.idle_interval_ms = srv_interval;
            }

            (void) opslet_json_iter_array(body_ptr, body_len, "messages",
                                          poll_msg_cb, &msg_count);
            free(dec_buf);

            g_hc.poll_backoff_ms = HTTP_CLI_RETRY_MIN_MS;
            if (msg_count > 0u) {
                uint64_t quick = (g_hc.idle_interval_ms < 200u) ? g_hc.idle_interval_ms : 200ULL;
                g_hc.next_poll_ms = now_ms + quick;
            } else if (dispatcher_active_tasks() > 0u || dispatcher_active_xfers() > 0u) {
                uint64_t act = (g_hc.idle_interval_ms < HTTP_CLI_ACTIVE_POLL_MS)
                                   ? g_hc.idle_interval_ms
                                   : HTTP_CLI_ACTIVE_POLL_MS;
                g_hc.next_poll_ms = now_ms + act;
            } else {
                g_hc.next_poll_ms = now_ms + (uint64_t) g_hc.idle_interval_ms;
            }
            OPSLET_LOGD("http-cli", "poll ok status=200 messages=%u interval_ms=%u",
                        (unsigned) msg_count, (unsigned) g_hc.idle_interval_ms);
        } else if (sig_ok && status == 401 && calibrated && !g_hc.poll_skew_retried) {
            g_hc.poll_skew_retried = true;
            g_hc.next_poll_ms = now_ms;
            OPSLET_LOGW("http-cli", "poll clock skew detected status=401 retrying url=%s",
                        http_cli_url_redacted());
        } else {
            g_hc.poll_skew_retried = false;
            OPSLET_LOGW("http-cli", "poll rejected status=%d signature_valid=%d url=%s",
                        status, sig_ok ? 1 : 0, http_cli_url_redacted());
            poll_schedule_backoff(now_ms);
        }
        c->is_closing = 1;
    } else if (ev == MG_EV_ERROR) {
        http_cli_invalidate_dns();
        if (c == g_hc.poll_conn && g_hc.next_poll_ms == 0u) {
            OPSLET_LOGW("http-cli", "poll connection error url=%s", http_cli_url_redacted());
            poll_schedule_backoff(pal_time_ms());
        }
    } else if (ev == MG_EV_CLOSE) {
        if (c == g_hc.poll_conn) {
            g_hc.poll_conn = NULL;
            free(g_hc.poll_req_body);
            g_hc.poll_req_body = NULL;
            g_hc.poll_req_len = 0u;
            if (g_hc.draining || g_hc.shutting_down) {
                return;
            }
            if (g_hc.next_poll_ms == 0u) {
                http_cli_invalidate_dns();
                poll_schedule_backoff(pal_time_ms());
            }
        }
    }
}

static void start_poll_req(void) {
    char url[640];
    char *hello = dispatcher_build_hello_data(false, NULL);
    opslet_jbuf_t jb;
    char *body;
    size_t blen = 0u;

    if (hello == NULL) {
        return;
    }
    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"node\":");
    (void) opslet_jbuf_append_cstr(&jb, hello);
    (void) opslet_jbuf_append_cstr(&jb, ",\"active_tasks\":");
    (void) opslet_jbuf_append_u64(&jb, dispatcher_active_tasks());
    (void) opslet_jbuf_append_cstr(&jb, ",\"active_xfers\":");
    (void) opslet_jbuf_append_u64(&jb, dispatcher_active_xfers());
    (void) opslet_jbuf_append_char(&jb, '}');
    free(hello);

    body = opslet_jbuf_detach(&jb, &blen);
    if (body == NULL) {
        return;
    }

    build_connect_url("/v1/agent/poll", url, sizeof(url));
    g_hc.poll_req_body = body;
    g_hc.poll_req_len = blen;
    g_hc.next_poll_ms = 0u;
    g_hc.poll_last_ms = pal_time_ms();
    g_hc.poll_conn = mg_http_connect(g_hc.mgr, url, poll_ev_handler, NULL);
    if (g_hc.poll_conn == NULL) {
        free(g_hc.poll_req_body);
        g_hc.poll_req_body = NULL;
        g_hc.poll_req_len = 0u;
        poll_schedule_backoff(pal_time_ms());
    }
}

/* =========================================================================
 * 2. Reply sub-client: POST /v1/agent/reply
 * ========================================================================= */

static bool http_status_is_permanent_4xx(int status) {
    return status >= 400 && status < 500 &&
           status != 401 && status != 408 && status != 429;
}

static void reply_drop_inflight(void) {
    size_t i;
    size_t drop = g_hc.reply_inflight;
    if (drop > g_hc.reply_count) {
        drop = g_hc.reply_count;
    }
    for (i = 0; i < drop; i++) {
        free(g_hc.reply_q[i].json);
    }
    if (drop < g_hc.reply_count) {
        memmove(&g_hc.reply_q[0], &g_hc.reply_q[drop],
                (g_hc.reply_count - drop) * sizeof(reply_item_t));
    }
    g_hc.reply_count -= drop;
    g_hc.reply_inflight = 0u;
}

static void reply_schedule_backoff(uint64_t now_ms) {
    http_cli_schedule_backoff(now_ms, &g_hc.reply_backoff_ms, &g_hc.next_reply_ms);
    OPSLET_LOGW("http-cli", "reply delivery failed url=%s backoff_ms=%llu",
                http_cli_url_redacted(), (unsigned long long) g_hc.reply_backoff_ms);
}

/* Reply sub-client event handler: batches queued JSON responses/events to
 * POST /v1/agent/reply, dropping permanent 4xx batches to avoid head-of-line
 * retry loops while retrying transient network/5xx errors with backoff. */
static void reply_ev_handler(struct mg_connection *c, int ev, void *ev_data) {
    if (g_hc.shutting_down && ev != MG_EV_CLOSE) {
        c->is_closing = 1;
        return;
    }
    if (ev == MG_EV_CONNECT) {
        char url[640];
        g_hc.reply_last_ms = pal_time_ms();
        build_endpoint_url("/v1/agent/reply", url, sizeof(url));
        if (mg_url_is_ssl(url)) {
            if (transport_tls_init_conn(c, url, false) != 0 || c->is_closing) {
                c->is_closing = 1;
                return;
            }
        }
        if (!write_http_request(c, "POST", url, "application/json",
                                g_hc.reply_req_body, g_hc.reply_req_len, NULL, false,
                                g_hc.reply_req_nonce,
                                g_hc.reply_req_path, sizeof(g_hc.reply_req_path))) {
            return;
        }
    } else if (ev == MG_EV_READ || ev == MG_EV_WRITE) {
        g_hc.reply_last_ms = pal_time_ms();
    } else if (ev == MG_EV_HTTP_MSG) {
        struct mg_http_message *hm = (struct mg_http_message *) ev_data;
        int status;
        uint64_t now_ms;
        bool calibrated = false;
        bool sig_ok;
        if (c != g_hc.reply_conn) {
            c->is_closing = 1;
            return;
        }
        status = mg_http_status(hm);
        now_ms = pal_time_ms();
        g_hc.reply_last_ms = now_ms;
        sig_ok = http_cli_verify_resp(hm, "POST", g_hc.reply_req_path,
                                      g_hc.reply_req_nonce, true, NULL, NULL, &calibrated);
        if (sig_ok && status >= 200 && status < 300) {
            reply_drop_inflight();
            g_hc.reply_skew_retried = false;
            g_hc.reply_backoff_ms = HTTP_CLI_RETRY_MIN_MS;
            g_hc.next_reply_ms = 0u;
        } else if (sig_ok && status == 401 && calibrated && !g_hc.reply_skew_retried) {
            g_hc.reply_skew_retried = true;
            g_hc.reply_inflight = 0u;
            g_hc.next_reply_ms = now_ms;
        } else if (sig_ok && http_status_is_permanent_4xx(status)) {
            /* Drop permanently rejected batch to prevent head-of-line poison loop */
            reply_drop_inflight();
            g_hc.reply_skew_retried = false;
            reply_schedule_backoff(now_ms);
        } else {
            g_hc.reply_skew_retried = false;
            g_hc.reply_inflight = 0u;
            reply_schedule_backoff(now_ms);
        }
        c->is_closing = 1;
    } else if (ev == MG_EV_CLOSE) {
        if (c == g_hc.reply_conn) {
            g_hc.reply_conn = NULL;
            if (!g_hc.shutting_down && g_hc.reply_inflight > 0u) {
                /* Request closed before HTTP 2xx: retry with exponential backoff */
                http_cli_invalidate_dns();
                g_hc.reply_inflight = 0u;
                reply_schedule_backoff(pal_time_ms());
            }
            free(g_hc.reply_req_body);
            g_hc.reply_req_body = NULL;
            g_hc.reply_req_len = 0u;
        }
    }
}

static void start_reply_req(void) {
    opslet_jbuf_t jb;
    char url[640];
    size_t i;
    char *body;
    size_t blen = 0u;

    if (g_hc.reply_count == 0u || g_hc.reply_conn != NULL) {
        return;
    }

    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"node_id\":");
    (void) opslet_jbuf_append_json_cstr(&jb, g_hc.cfg->node_id);
    (void) opslet_jbuf_append_cstr(&jb, ",\"messages\":[");
    for (i = 0; i < g_hc.reply_count; i++) {
        if (i > 0u) {
            (void) opslet_jbuf_append_char(&jb, ',');
        }
        (void) opslet_jbuf_append_raw(&jb, g_hc.reply_q[i].json, g_hc.reply_q[i].len);
    }
    (void) opslet_jbuf_append_cstr(&jb, "]}");

    body = opslet_jbuf_detach(&jb, &blen);
    if (body == NULL) {
        return;
    }

    build_connect_url("/v1/agent/reply", url, sizeof(url));
    g_hc.reply_req_body = body;
    g_hc.reply_req_len = blen;
    g_hc.reply_inflight = g_hc.reply_count;
    g_hc.reply_last_ms = pal_time_ms();
    g_hc.reply_conn = mg_http_connect(g_hc.mgr, url, reply_ev_handler, NULL);
    if (g_hc.reply_conn == NULL) {
        free(g_hc.reply_req_body);
        g_hc.reply_req_body = NULL;
        g_hc.reply_req_len = 0u;
        g_hc.reply_inflight = 0u;
        reply_schedule_backoff(pal_time_ms());
    }
}

/* =========================================================================
 * 3. Frames sub-client: POST /v1/agent/frames
 * ========================================================================= */

static void frames_release_inflight(void) {
    free(g_hc.frames_inflight);
    g_hc.frames_inflight = NULL;
    g_hc.frames_inflight_len = 0u;
    g_hc.frames_inflight_is_file = false;
    g_hc.frames_inflight_xfer_id[0] = '\0';
    g_hc.frames_inflight_stream = 0u;
    g_hc.frames_inflight_last_seq = 0u;
    g_hc.frames_inflight_eof = false;
    g_hc.frames_retries = 0u;
}

static void frames_retry_or_drop_exec(uint64_t now_ms, bool retryable) {
    if (retryable && g_hc.frames_retries < HTTP_CLI_FRAMES_MAX_RETRIES) {
        g_hc.frames_retries++;
        g_hc.next_frames_ms = now_ms + (500ULL << (g_hc.frames_retries - 1u));
        return;
    }
    frames_release_inflight();
    g_hc.next_frames_ms = now_ms + 500ULL;
}

static bool frames_send_current(struct mg_connection *c) {
    char url[640];
    build_endpoint_url("/v1/agent/frames", url, sizeof(url));
    return write_http_request(c, "POST", url, "application/octet-stream",
                              g_hc.frames_inflight, g_hc.frames_inflight_len, NULL, true,
                              g_hc.frames_req_nonce,
                              g_hc.frames_req_path, sizeof(g_hc.frames_req_path));
}

static void frames_ev_handler(struct mg_connection *c, int ev, void *ev_data) {
    if ((g_hc.draining || g_hc.shutting_down) && ev != MG_EV_CLOSE) {
        c->is_closing = 1;
        return;
    }
    if (ev == MG_EV_CONNECT) {
        char url[640];
        if (c != g_hc.frames_conn || g_hc.frames_inflight == NULL) {
            c->is_closing = 1;
            return;
        }
        g_hc.frames_last_ms = pal_time_ms();
        build_endpoint_url("/v1/agent/frames", url, sizeof(url));
        if (mg_url_is_ssl(url)) {
            if (transport_tls_init_conn(c, url, false) != 0 || c->is_closing) {
                c->is_closing = 1;
                return;
            }
        }
        (void) frames_send_current(c);
    } else if (ev == MG_EV_READ || ev == MG_EV_WRITE) {
        if (c == g_hc.frames_conn) {
            g_hc.frames_last_ms = pal_time_ms();
        }
    } else if (ev == MG_EV_HTTP_MSG) {
        struct mg_http_message *hm = (struct mg_http_message *) ev_data;
        int status;
        bool ok;
        bool calibrated = false;
        bool sig_ok;
        bool wants_close;
        uint64_t now_ms;
        if (c != g_hc.frames_conn || g_hc.frames_idle || g_hc.frames_inflight == NULL) {
            c->is_closing = 1;
            return;
        }
        status = mg_http_status(hm);
        wants_close = http_resp_wants_close(hm);
        now_ms = pal_time_ms();
        g_hc.frames_last_ms = now_ms;
        g_hc.frames_handled = true;
        g_hc.frames_reused = false;
        sig_ok = http_cli_verify_resp(hm, "POST", g_hc.frames_req_path,
                                      g_hc.frames_req_nonce, true, NULL, NULL, &calibrated);
        ok = sig_ok && (status >= 200 && status < 300);

        if (sig_ok && status == 401 && calibrated && !g_hc.frames_skew_retried) {
            g_hc.frames_skew_retried = true;
            g_hc.next_frames_ms = now_ms;
            c->is_closing = 1;
        } else if (g_hc.frames_inflight_is_file) {
#if OPSLET_ENABLE_FILE_XFER
            uint32_t sid = g_hc.frames_inflight_stream;
            uint32_t lseq = g_hc.frames_inflight_last_seq;
            bool eof = g_hc.frames_inflight_eof;
            if (ok) {
                g_hc.frames_inflight_is_file = false;
                file_xfer_http_get_batch_acked(sid, lseq, eof);
                g_hc.frames_skew_retried = false;
                frames_release_inflight();
                g_hc.next_frames_ms = 0u;
            } else if (!(sig_ok && http_status_is_permanent_4xx(status)) &&
                       g_hc.frames_retries < HTTP_CLI_FRAMES_MAX_RETRIES) {
                g_hc.frames_retries++;
                g_hc.next_frames_ms = now_ms + (500ULL << (g_hc.frames_retries - 1u));
                wants_close = true;
            } else {
                g_hc.frames_inflight_is_file = false;
                file_xfer_http_get_abort(sid, "console rejected frames upload");
                g_hc.frames_skew_retried = false;
                frames_release_inflight();
                g_hc.next_frames_ms = now_ms + 500ULL;
                wants_close = true;
            }
#else
            g_hc.frames_skew_retried = false;
            frames_release_inflight();
            g_hc.next_frames_ms = ok ? 0u : (now_ms + 500ULL);
#endif
            if (ok && !wants_close) {
                g_hc.frames_idle = true;
                g_hc.frames_idle_since_ms = now_ms;
            } else {
                c->is_closing = 1;
            }
        } else if (ok) {
            g_hc.frames_skew_retried = false;
            frames_release_inflight();
            g_hc.next_frames_ms = 0u;
            if (!wants_close) {
                g_hc.frames_idle = true;
                g_hc.frames_idle_since_ms = now_ms;
            } else {
                c->is_closing = 1;
            }
        } else {
            g_hc.frames_skew_retried = false;
            frames_retry_or_drop_exec(now_ms, !(sig_ok && http_status_is_permanent_4xx(status)));
            c->is_closing = 1;
        }
    } else if (ev == MG_EV_CLOSE) {
        if (c == g_hc.frames_conn) {
            bool was_idle = g_hc.frames_idle;
            bool was_reused = g_hc.frames_reused;
            g_hc.frames_conn = NULL;
            g_hc.frames_idle = false;
            g_hc.frames_reused = false;
            if (g_hc.draining || g_hc.shutting_down) {
                return;
            }
            if (!was_idle && !g_hc.frames_handled && g_hc.frames_inflight != NULL) {
                uint64_t now_ms = pal_time_ms();
                if (was_reused) {
                    /* Server closed idle keep-alive socket during reuse; retry on fresh conn */
                    g_hc.next_frames_ms = now_ms;
                } else {
                    http_cli_invalidate_dns();
                    if (g_hc.frames_inflight_is_file) {
                        if (g_hc.frames_retries < HTTP_CLI_FRAMES_MAX_RETRIES) {
                            g_hc.frames_retries++;
                            g_hc.next_frames_ms = now_ms + (500ULL << (g_hc.frames_retries - 1u));
                        } else {
#if OPSLET_ENABLE_FILE_XFER
                            file_xfer_http_get_abort(g_hc.frames_inflight_stream,
                                                     "frames upload connection closed");
#endif
                            frames_release_inflight();
                            g_hc.next_frames_ms = now_ms + 500ULL;
                        }
                    } else {
                        frames_retry_or_drop_exec(now_ms, true);
                    }
                }
            }
        }
    }
}

static void start_frames_post(uint8_t *buf, size_t len, bool is_file,
                              const char *xfer_id, uint32_t stream_id,
                              uint32_t last_seq, bool eof) {
    char url[640];

    g_hc.frames_inflight = buf;
    g_hc.frames_inflight_len = len;
    g_hc.frames_inflight_is_file = is_file;
    if (is_file && xfer_id != NULL) {
        if (xfer_id != g_hc.frames_inflight_xfer_id) {
            opslet_snprintf(g_hc.frames_inflight_xfer_id, sizeof(g_hc.frames_inflight_xfer_id),
                     "%s", xfer_id);
        }
    } else {
        g_hc.frames_inflight_xfer_id[0] = '\0';
    }
    g_hc.frames_inflight_stream = stream_id;
    g_hc.frames_inflight_last_seq = last_seq;
    g_hc.frames_inflight_eof = eof;
    g_hc.frames_handled = false;
    g_hc.frames_last_ms = pal_time_ms();

    if (g_hc.frames_conn != NULL && g_hc.frames_idle &&
        !g_hc.frames_conn->is_closing && !g_hc.frames_conn->is_draining) {
        g_hc.frames_idle = false;
        g_hc.frames_reused = true;
        if (frames_send_current(g_hc.frames_conn)) {
            return;
        }
        g_hc.frames_conn = NULL;
        g_hc.frames_reused = false;
    } else if (g_hc.frames_conn != NULL) {
        g_hc.frames_conn->is_closing = 1;
        g_hc.frames_conn = NULL;
        g_hc.frames_idle = false;
    }

    build_connect_url("/v1/agent/frames", url, sizeof(url));
    g_hc.frames_idle = false;
    g_hc.frames_reused = false;
    g_hc.frames_conn = mg_http_connect(g_hc.mgr, url, frames_ev_handler, NULL);
    if (g_hc.frames_conn == NULL) {
        uint64_t now_ms = pal_time_ms();
        if (is_file) {
            if (g_hc.frames_retries < HTTP_CLI_FRAMES_MAX_RETRIES) {
                g_hc.frames_retries++;
                g_hc.next_frames_ms = now_ms + (500ULL << (g_hc.frames_retries - 1u));
            } else {
#if OPSLET_ENABLE_FILE_XFER
                file_xfer_http_get_abort(stream_id, "failed to connect for frames upload");
#endif
                frames_release_inflight();
                g_hc.next_frames_ms = now_ms + 1000ULL;
            }
        } else {
            frames_retry_or_drop_exec(now_ms, true);
        }
    }
}

/* =========================================================================
 * 4. Reverse HTTP file PUT pull sub-client: GET /v1/agent/file/{xfer_id}
 * ========================================================================= */

#if OPSLET_ENABLE_FILE_XFER
static bool parse_content_range(const struct mg_str *cr, uint64_t *out_start,
                                uint64_t *out_end, uint64_t *out_total) {
    const char *p;
    const char *end;
    const char *dash;
    const char *slash;
    uint64_t rstart = 0u;
    uint64_t rend = 0u;
    uint64_t rtotal = 0u;

    if (cr == NULL || cr->len < 7u) {
        return false;
    }
    p = cr->buf;
    end = cr->buf + cr->len;
    while (p < end && (*p == ' ' || *p == '\t')) p++;
    if ((size_t) (end - p) < 6u || strncasecmp(p, "bytes ", 6u) != 0) {
        return false;
    }
    p += 6u;
    while (p < end && (*p == ' ' || *p == '\t')) p++;
    dash = (const char *) memchr(p, '-', (size_t) (end - p));
    if (dash == NULL) {
        return false;
    }
    slash = (const char *) memchr(dash + 1, '/', (size_t) (end - (dash + 1)));
    if (slash == NULL) {
        return false;
    }
    if (!opslet_parse_u64_slice(p, (size_t) (dash - p), &rstart) ||
        !opslet_parse_u64_slice(dash + 1, (size_t) (slash - (dash + 1)), &rend) ||
        !opslet_parse_u64_slice(slash + 1, (size_t) (end - (slash + 1)), &rtotal)) {
        return false;
    }
    if (rend < rstart || rend >= rtotal) {
        return false;
    }
    *out_start = rstart;
    *out_end = rend;
    *out_total = rtotal;
    return true;
}

static void pull_pop_front(void) {
    if (g_hc.pull_count == 0u) {
        return;
    }
    opslet_chacha20_wipe(&g_hc.pull_q[0].chacha);
    if (g_hc.pull_count > 1u) {
        memmove(&g_hc.pull_q[0], &g_hc.pull_q[1],
                (g_hc.pull_count - 1u) * sizeof(file_pull_job_t));
    }
    g_hc.pull_count--;
    memset(&g_hc.pull_q[g_hc.pull_count], 0, sizeof(file_pull_job_t));
}

static void pull_rotate_front(void) {
    file_pull_job_t tmp;
    if (g_hc.pull_count <= 1u) {
        return;
    }
    opslet_chacha20_wipe(&g_hc.pull_q[0].chacha);
    g_hc.pull_q[0].crypto_active = false;
    tmp = g_hc.pull_q[0];
    memmove(&g_hc.pull_q[0], &g_hc.pull_q[1],
            (g_hc.pull_count - 1u) * sizeof(file_pull_job_t));
    g_hc.pull_q[g_hc.pull_count - 1u] = tmp;
    opslet_sec_wipe(&tmp, sizeof(tmp));
}

static bool pull_conn_matches_front(void) {
    return g_hc.pull_count > 0u &&
           g_hc.pull_conn_xfer_id[0] != '\0' &&
           strcmp(g_hc.pull_q[0].xfer_id, g_hc.pull_conn_xfer_id) == 0;
}

static uint32_t pull_range_size(void) {
    if (g_hc.cfg != NULL && g_hc.cfg->http_pull_chunk_size >= 65536u &&
        g_hc.cfg->http_pull_chunk_size <= 1048576u) {
        return g_hc.cfg->http_pull_chunk_size;
    }
    return HTTP_CLI_PULL_RANGE_DEF;
}

static bool pull_verify_chunk_sha(file_pull_job_t *job) {
    char actual[65];
    if (job->expected_chunk_sha[0] == '\0') {
        return false;
    }
    opslet_sha256_final_hex(&job->chunk_sha_ctx, actual);
    return opslet_sec_ct_equal(actual, job->expected_chunk_sha, 64u);
}

static int pull_process_wire_bytes(file_pull_job_t *job, const uint8_t *data, size_t len) {
    if (job->expected_chunk_sha[0] != '\0') {
        opslet_sha256_update(&job->chunk_sha_ctx, data, len);
    }
    if (!job->crypto_active) {
        return file_xfer_http_pull_write(job->xfer_id, data, len);
    }
    {
        size_t off = 0u;
        while (off < len) {
            size_t chunk = len - off;
            int wrc;
            if (chunk > sizeof(s_pull_dec_buf)) {
                chunk = sizeof(s_pull_dec_buf);
            }
            if (opslet_chacha20_update(&job->chacha, data + off, s_pull_dec_buf, chunk) != 0) {
                return -1;
            }
            wrc = file_xfer_http_pull_write(job->xfer_id, s_pull_dec_buf, chunk);
            if (wrc != 0) {
                return wrc;
            }
            off += chunk;
        }
    }
    return 0;
}

static int pull_chunk_write_cb(void *ctx, const uint8_t *data, size_t len) {
    file_pull_job_t *job = (file_pull_job_t *) ctx;
    int wrc;
    if (job->http_status == 206 &&
        ((uint64_t) len > job->slice_expected_len ||
         job->resp_received > job->slice_expected_len - (uint64_t) len)) {
        job->slice_len_err = true;
        return -1;
    }
    wrc = pull_process_wire_bytes(job, data, len);
    if (wrc != 0) {
        if (wrc == -2) {
            job->size_err = true;
        }
        return -1;
    }
    job->resp_received += (uint64_t) len;
    job->offset += (uint64_t) len;
    return 0;
}

static void pull_finish_slice(struct mg_connection *c, file_pull_job_t *job, bool zero_body) {
    bool done;
    bool can_keep_alive;
    uint64_t confirmed = 0u;

    opslet_chacha20_wipe(&job->chacha);
    job->crypto_active = false;
    if (job->http_status == 206 && job->resp_received != job->slice_expected_len) {
        file_xfer_http_pull_abort(job->xfer_id, OPSLET_ERR_CHECKSUM_MISMATCH,
                                  "206 response length does not match Content-Range");
        pull_pop_front();
        g_hc.pull_conn_xfer_id[0] = '\0';
        c->recv.len = 0u;
        c->is_closing = 1;
        return;
    }
    if (!pull_verify_chunk_sha(job)) {
        if (file_xfer_http_pull_rollback_slice(job->xfer_id, &confirmed) != 0) {
            file_xfer_http_pull_abort(job->xfer_id, OPSLET_ERR_INTERNAL_ERROR,
                                      "rollback truncate failed");
            pull_pop_front();
            g_hc.pull_conn_xfer_id[0] = '\0';
            c->recv.len = 0u;
            c->is_closing = 1;
            return;
        }
        job->offset = confirmed;
        if (job->slice_retries < HTTP_CLI_PULL_MAX_RETRIES) {
            job->slice_retries++;
            job->retry_pending = true;
            g_hc.next_pull_ms = pal_time_ms() + (500ULL << (job->slice_retries - 1u));
        } else {
            file_xfer_http_pull_abort(job->xfer_id, OPSLET_ERR_CHECKSUM_MISMATCH,
                                      "response chunk checksum mismatch");
            pull_pop_front();
            g_hc.pull_conn_xfer_id[0] = '\0';
        }
        c->recv.len = 0u;
        c->is_closing = 1;
        return;
    }

    if (file_xfer_http_pull_commit_slice(job->xfer_id, job->offset) != 0) {
        file_xfer_http_pull_abort(job->xfer_id, OPSLET_ERR_INTERNAL_ERROR, "disk flush error");
        pull_pop_front();
        g_hc.pull_conn_xfer_id[0] = '\0';
        c->recv.len = 0u;
        c->is_closing = 1;
        return;
    }

    job->skew_retried = false;
    job->slice_retries = 0u;
    done = job->full_stream ||
           (job->has_total && job->offset >= job->total_size) ||
           (!job->has_total && job->expected_size > 0u && job->offset >= job->expected_size) ||
           (zero_body && (!job->has_total || job->offset >= job->total_size));

    can_keep_alive = !job->peer_wants_close &&
                     c->recv.len == 0u &&
                     g_hc.pull_http_pfn != NULL &&
                     !c->is_closing && !c->is_draining;

    if (done) {
        (void) file_xfer_http_pull_finish(job->xfer_id);
        pull_pop_front();
        g_hc.pull_conn_xfer_id[0] = '\0';
    } else {
        job->headers_done = false;
        g_hc.pull_conn_xfer_id[0] = '\0';
        pull_rotate_front();
    }

    if (can_keep_alive) {
        /* Defer c->pfn restore to start_next_pull_req() so Mongoose's post-HDRS
         * detach (c->pfn = NULL) cannot overwrite it if we finished inside HDRS. */
        g_hc.pull_idle = true;
        g_hc.pull_idle_since_ms = pal_time_ms();
    } else {
        c->recv.len = 0u;
        c->is_closing = 1;
    }
}

static void pull_consume_chunked(struct mg_connection *c, file_pull_job_t *job) {
    size_t consumed = 0u;
    const char *err_msg = NULL;
    opslet_http_chunk_rc_t rc;

    rc = opslet_http_chunk_feed(&job->chunk_dec, c->recv.buf, c->recv.len,
                                &consumed, pull_chunk_write_cb, job, &err_msg);
    if (consumed > 0u) {
        mg_iobuf_del(&c->recv, 0, consumed);
    }
    if (rc == OPSLET_CHUNK_ERR_PROTO || rc == OPSLET_CHUNK_ERR_CB) {
        int ecode = (rc == OPSLET_CHUNK_ERR_CB && job->slice_len_err)
                        ? OPSLET_ERR_CHECKSUM_MISMATCH
                        : (rc == OPSLET_CHUNK_ERR_CB && job->size_err)
                              ? OPSLET_ERR_BAD_REQUEST
                              : OPSLET_ERR_INTERNAL_ERROR;
        const char *msg = (rc == OPSLET_CHUNK_ERR_CB)
                              ? (job->slice_len_err
                                     ? "206 response length does not match Content-Range"
                                     : (job->size_err ? "file exceeds size limit"
                                                      : "disk write error"))
                              : (err_msg != NULL ? err_msg : "malformed chunk");
        file_xfer_http_pull_abort(job->xfer_id, ecode, msg);
        pull_pop_front();
        g_hc.pull_conn_xfer_id[0] = '\0';
        c->recv.len = 0u;
        c->is_closing = 1;
        return;
    }
    if (rc == OPSLET_CHUNK_DONE_RC) {
        pull_finish_slice(c, job, job->resp_received == 0u);
    }
}

static void pull_consume_recv(struct mg_connection *c) {
    file_pull_job_t *job;
    if (!pull_conn_matches_front()) {
        c->recv.len = 0u;
        c->is_closing = 1;
        return;
    }
    job = &g_hc.pull_q[0];
    g_hc.pull_last_ms = pal_time_ms();

    if (job->is_chunked) {
        pull_consume_chunked(c, job);
        return;
    }

    if (c->recv.len > 0u) {
        size_t take = c->recv.len;
        if (job->use_length) {
            uint64_t rem = (job->resp_received < job->resp_len)
                               ? (job->resp_len - job->resp_received)
                               : 0u;
            if ((uint64_t) take > rem) {
                take = (size_t) rem;
            }
        }
        if (take > 0u) {
            int wrc = pull_process_wire_bytes(job, c->recv.buf, take);
            if (wrc != 0) {
                file_xfer_http_pull_abort(job->xfer_id,
                                          wrc == -2 ? OPSLET_ERR_BAD_REQUEST
                                                    : OPSLET_ERR_INTERNAL_ERROR,
                                          wrc == -2 ? "file exceeds size limit"
                                                    : "disk write error");
                pull_pop_front();
                g_hc.pull_conn_xfer_id[0] = '\0';
                c->recv.len = 0u;
                c->is_closing = 1;
                return;
            }
            job->resp_received += (uint64_t) take;
            job->offset += (uint64_t) take;
            mg_iobuf_del(&c->recv, 0, take);
        }
    }

    if (job->use_length && job->resp_received >= job->resp_len) {
        pull_finish_slice(c, job, job->resp_len == 0u);
    }
}

static bool pull_send_range_req(struct mg_connection *c, file_pull_job_t *job) {
    char suffix[96];
    char url[640];
    char range_hdr[96];

    opslet_snprintf(suffix, sizeof(suffix), "/v1/agent/file/%s", job->xfer_id);
    build_endpoint_url(suffix, url, sizeof(url));

    job->slice_start_offset = job->offset;
    job->headers_done = false;
    job->net_err = false;
    job->peer_wants_close = false;
    range_hdr[0] = '\0';
    if (job->expected_size == 0u || job->offset < job->expected_size) {
        uint64_t rsz = (uint64_t) pull_range_size();
        uint64_t end = job->offset + rsz - 1ULL;
        if (job->expected_size > 0u && end >= job->expected_size) {
            end = job->expected_size - 1ULL;
        }
        opslet_snprintf(range_hdr, sizeof(range_hdr), "Range: bytes=%llu-%llu\r\n",
                 (unsigned long long) job->offset, (unsigned long long) end);
    }
    return write_http_request(c, "GET", url, NULL, NULL, 0u, range_hdr, true,
                              job->req_nonce, job->req_path, sizeof(job->req_path));
}

/* Reverse-HTTP file PUT pull handler: fetches file data from console via
 * ranged GET /v1/agent/file/{xfer_id} over a Keep-Alive connection, verifies
 * per-slice SHA-256 and X-File-Mtime consistency, and feeds bytes into file_xfer. */
static void pull_ev_handler(struct mg_connection *c, int ev, void *ev_data) {
    if ((g_hc.draining || g_hc.shutting_down) && ev != MG_EV_CLOSE) {
        c->is_closing = 1;
        return;
    }
    if (ev == MG_EV_CONNECT) {
        char suffix[96];
        char url[640];
        file_pull_job_t *job;

        g_hc.pull_last_ms = pal_time_ms();
        if (c->pfn != NULL) {
            g_hc.pull_http_pfn = c->pfn;
        }
        if (!pull_conn_matches_front()) {
            c->is_closing = 1;
            return;
        }
        job = &g_hc.pull_q[0];
        opslet_snprintf(suffix, sizeof(suffix), "/v1/agent/file/%s", job->xfer_id);
        build_endpoint_url(suffix, url, sizeof(url));
        if (mg_url_is_ssl(url)) {
            if (transport_tls_init_conn(c, url, false) != 0 || c->is_closing) {
                c->is_closing = 1;
                return;
            }
        }
        (void) pull_send_range_req(c, job);
    } else if (ev == MG_EV_HTTP_HDRS) {
        struct mg_http_message *hm = (struct mg_http_message *) ev_data;
        file_pull_job_t *job;
        int status;
        bool has_cl = false;
        uint64_t cl_val = 0u;
        bool has_te = false;
        bool is_chunked = false;
        int hdr_rc;
        struct mg_str *cr;
        struct mg_str *hdr_mtime;
        size_t head_len = hm->head.len;

        g_hc.pull_last_ms = pal_time_ms();
        if (c->pfn != NULL) {
            g_hc.pull_http_pfn = c->pfn;
        }
        if (!pull_conn_matches_front()) {
            mg_iobuf_del(&c->recv, 0, head_len);
            c->is_closing = 1;
            return;
        }
        job = &g_hc.pull_q[0];
        g_hc.pull_reused = false;
        status = mg_http_status(hm);
        if (status == 401) {
            /* Keep headers buffered so MG_EV_HTTP_MSG can verify signed 401 and calibrate clock */
            return;
        }
        job->http_status = status;
        job->headers_done = true;
        job->net_err = false;
        job->size_err = false;
        job->slice_len_err = false;
        job->peer_wants_close = http_resp_wants_close(hm);
        job->resp_received = 0u;
        job->resp_len = 0u;
        job->slice_expected_len = 0u;
        job->use_length = false;
        job->is_chunked = false;
        opslet_http_chunk_init(&job->chunk_dec, false);
        opslet_sha256_init(&job->chunk_sha_ctx);
        opslet_chacha20_wipe(&job->chacha);
        job->crypto_active = false;
        job->expected_chunk_sha[0] = '\0';
        job->full_stream = false;

        if (status == 416 && !job->has_total && job->expected_size == 0u) {
            bool sig_ok = http_cli_verify_resp(hm, "GET", job->req_path, job->req_nonce,
                                               false, job->expected_chunk_sha, NULL, NULL);
            mg_iobuf_del(&c->recv, 0, head_len);
            if (!sig_ok) {
                file_xfer_http_pull_abort(job->xfer_id, OPSLET_ERR_UNAUTHORIZED,
                                          "invalid response signature");
            } else {
                (void) file_xfer_http_pull_finish(job->xfer_id);
            }
            pull_pop_front();
            g_hc.pull_conn_xfer_id[0] = '\0';
            c->is_closing = 1;
            return;
        }
        if (status != 200 && status != 206) {
            int abort_code = (status == 409) ? OPSLET_ERR_CONFLICT :
                             (status == 403) ? OPSLET_ERR_FORBIDDEN :
                             (status == 404) ? OPSLET_ERR_NOT_FOUND :
                                               OPSLET_ERR_INTERNAL_ERROR;
            mg_iobuf_del(&c->recv, 0, head_len);
            file_xfer_http_pull_abort(job->xfer_id, abort_code,
                                      status == 409 ? "source file modified during transfer"
                                                    : "console file pull HTTP error");
            pull_pop_front();
            g_hc.pull_conn_xfer_id[0] = '\0';
            c->is_closing = 1;
            return;
        }
        if (status == 200 && job->offset > 0u) {
            mg_iobuf_del(&c->recv, 0, head_len);
            file_xfer_http_pull_abort(job->xfer_id, OPSLET_ERR_CONFLICT,
                                      "server returned 200 OK for non-zero Range request");
            pull_pop_front();
            g_hc.pull_conn_xfer_id[0] = '\0';
            c->is_closing = 1;
            return;
        }

        {
            char resp_nonce[33];
            if (!http_cli_verify_resp(hm, "GET", job->req_path, job->req_nonce,
                                      false, job->expected_chunk_sha, resp_nonce, NULL)) {
                mg_iobuf_del(&c->recv, 0, head_len);
                file_xfer_http_pull_abort(job->xfer_id, OPSLET_ERR_UNAUTHORIZED,
                                          "invalid file response signature");
                pull_pop_front();
                g_hc.pull_conn_xfer_id[0] = '\0';
                c->is_closing = 1;
                return;
            }
            if (g_hc.cfg != NULL && g_hc.cfg->encrypt) {
                uint8_t key[OPSLET_SEC_KEY_SIZE];
                uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE];
                if (opslet_sec_http_derive_resp_key(
                        g_hc.cfg->token, strlen(g_hc.cfg->token),
                        g_hc.cfg->node_id, strlen(g_hc.cfg->node_id),
                        job->req_nonce, resp_nonce, key, nonce) != 0) {
                    mg_iobuf_del(&c->recv, 0, head_len);
                    file_xfer_http_pull_abort(job->xfer_id, OPSLET_ERR_INTERNAL_ERROR,
                                              "crypto init error");
                    pull_pop_front();
                    g_hc.pull_conn_xfer_id[0] = '\0';
                    c->is_closing = 1;
                    return;
                }
                opslet_chacha20_init(&job->chacha, key, nonce, 0u);
                opslet_sec_wipe(key, sizeof(key));
                opslet_sec_wipe(nonce, sizeof(nonce));
                job->crypto_active = true;
            }
        }

        hdr_mtime = mg_http_get_header(hm, "X-File-Mtime");
        if (hdr_mtime != NULL && hdr_mtime->len > 0u) {
            uint64_t mval = 0u;
            if (opslet_parse_u64_slice(hdr_mtime->buf, hdr_mtime->len, &mval)) {
                if (!job->has_mtime) {
                    job->has_mtime = true;
                    job->file_mtime_ms = mval;
                } else if (mval != job->file_mtime_ms) {
                    mg_iobuf_del(&c->recv, 0, head_len);
                    file_xfer_http_pull_abort(job->xfer_id, OPSLET_ERR_CONFLICT,
                                              "source file modified during transfer");
                    pull_pop_front();
                    g_hc.pull_conn_xfer_id[0] = '\0';
                    c->is_closing = 1;
                    return;
                }
            }
        }

        hdr_rc = dispatcher_validate_http_headers(hm, &has_cl, &cl_val, &has_te, &is_chunked);
        if (hdr_rc != 0) {
            mg_iobuf_del(&c->recv, 0, head_len);
            file_xfer_http_pull_abort(job->xfer_id, OPSLET_ERR_INTERNAL_ERROR,
                                      "invalid HTTP framing headers in file pull response");
            pull_pop_front();
            g_hc.pull_conn_xfer_id[0] = '\0';
            c->is_closing = 1;
            return;
        }
        if (has_te && is_chunked) {
            job->is_chunked = true;
        } else if (has_cl) {
            job->use_length = true;
            job->resp_len = cl_val;
        }
        if (status == 206) {
            uint64_t cr_start = 0u;
            uint64_t cr_end = 0u;
            uint64_t cr_total = 0u;
            uint64_t cr_len;
            if (!job->is_chunked && !job->use_length) {
                mg_iobuf_del(&c->recv, 0, head_len);
                file_xfer_http_pull_abort(job->xfer_id, OPSLET_ERR_INTERNAL_ERROR,
                                          "206 response missing Content-Length");
                pull_pop_front();
                g_hc.pull_conn_xfer_id[0] = '\0';
                c->is_closing = 1;
                return;
            }
            cr = mg_http_get_header(hm, "Content-Range");
            if (!parse_content_range(cr, &cr_start, &cr_end, &cr_total) ||
                cr_start != job->offset) {
                mg_iobuf_del(&c->recv, 0, head_len);
                file_xfer_http_pull_abort(job->xfer_id, OPSLET_ERR_CHECKSUM_MISMATCH,
                                          "invalid Content-Range in 206 response");
                pull_pop_front();
                g_hc.pull_conn_xfer_id[0] = '\0';
                c->is_closing = 1;
                return;
            }
            cr_len = (cr_end - cr_start) + 1ULL;
            if (job->use_length && job->resp_len != cr_len) {
                mg_iobuf_del(&c->recv, 0, head_len);
                file_xfer_http_pull_abort(job->xfer_id, OPSLET_ERR_CHECKSUM_MISMATCH,
                                          "206 Content-Length does not match Content-Range");
                pull_pop_front();
                g_hc.pull_conn_xfer_id[0] = '\0';
                c->is_closing = 1;
                return;
            }
            if ((job->has_total && cr_total != job->total_size) ||
                (job->expected_size > 0u && cr_total != job->expected_size)) {
                mg_iobuf_del(&c->recv, 0, head_len);
                file_xfer_http_pull_abort(job->xfer_id, OPSLET_ERR_CONFLICT,
                                          "source file size changed during transfer");
                pull_pop_front();
                g_hc.pull_conn_xfer_id[0] = '\0';
                c->is_closing = 1;
                return;
            }
            job->slice_expected_len = cr_len;
            job->total_size = cr_total;
            job->has_total = true;
        } else {
            job->full_stream = true;
        }

        /* All hm headers parsed; now detach mongoose full-body buffering */
        mg_iobuf_del(&c->recv, 0, head_len);

        pull_consume_recv(c);
    } else if (ev == MG_EV_HTTP_MSG) {
        struct mg_http_message *hm = (struct mg_http_message *) ev_data;
        if (pull_conn_matches_front()) {
            file_pull_job_t *job = &g_hc.pull_q[0];
            bool calibrated = false;
            bool sig_ok = http_cli_verify_resp(hm, "GET", job->req_path, job->req_nonce,
                                               true, NULL, NULL, &calibrated);
            if (sig_ok && calibrated && !job->skew_retried) {
                job->skew_retried = true;
                job->retry_pending = true;
                g_hc.next_pull_ms = pal_time_ms();
            } else {
                file_xfer_http_pull_abort(job->xfer_id, OPSLET_ERR_UNAUTHORIZED,
                                          "console file pull unauthorized");
                pull_pop_front();
                g_hc.pull_conn_xfer_id[0] = '\0';
            }
        }
        c->is_closing = 1;
    } else if (ev == MG_EV_READ) {
        if (pull_conn_matches_front() && g_hc.pull_q[0].headers_done) {
            pull_consume_recv(c);
        }
    } else if (ev == MG_EV_ERROR) {
        if (pull_conn_matches_front()) {
            g_hc.pull_q[0].net_err = true;
        }
    } else if (ev == MG_EV_CLOSE) {
        if (c == g_hc.pull_conn) {
            bool matched = pull_conn_matches_front();
            bool was_idle = g_hc.pull_idle;
            bool was_reused = g_hc.pull_reused;
            g_hc.pull_conn = NULL;
            g_hc.pull_idle = false;
            g_hc.pull_reused = false;
            g_hc.pull_conn_xfer_id[0] = '\0';
            if (g_hc.draining || g_hc.shutting_down) {
                if (matched) {
                    opslet_chacha20_wipe(&g_hc.pull_q[0].chacha);
                    g_hc.pull_q[0].crypto_active = false;
                }
                return;
            }
            if (was_idle) {
                return;
            }
            if (matched) {
                file_pull_job_t *job = &g_hc.pull_q[0];
                opslet_chacha20_wipe(&job->chacha);
                job->crypto_active = false;
                if (!file_xfer_http_pull_is_active(job->xfer_id)) {
                    pull_pop_front();
                } else if (job->retry_pending) {
                    job->retry_pending = false;
                    job->headers_done = false;
                } else if (was_reused && !job->headers_done) {
                    /* Server closed idle keep-alive socket during reuse; reconnect immediately */
                    g_hc.next_pull_ms = pal_time_ms();
                } else if (!job->headers_done || job->net_err ||
                           (job->is_chunked && job->chunk_dec.state != OPSLET_CHUNK_DONE) ||
                           (job->use_length && job->resp_received < job->resp_len)) {
                    uint64_t confirmed = 0u;
                    http_cli_invalidate_dns();
                    if (file_xfer_http_pull_rollback_slice(job->xfer_id, &confirmed) != 0) {
                        file_xfer_http_pull_abort(job->xfer_id, OPSLET_ERR_INTERNAL_ERROR,
                                                  "rollback truncate failed");
                        pull_pop_front();
                        return;
                    }
                    job->offset = confirmed;
                    job->headers_done = false;
                    if (job->slice_retries < HTTP_CLI_PULL_MAX_RETRIES) {
                        job->slice_retries++;
                        g_hc.next_pull_ms = pal_time_ms() + (500ULL << (job->slice_retries - 1u));
                    } else {
                        /* Suspend transfer so console can resume with resume_id */
                        file_xfer_http_pull_suspend(job->xfer_id);
                        pull_pop_front();
                    }
                } else if (job->full_stream && !job->use_length && !job->is_chunked) {
                    /* EOF-delimited 200 OK body finished */
                    if (!pull_verify_chunk_sha(job)) {
                        file_xfer_http_pull_abort(job->xfer_id, OPSLET_ERR_CHECKSUM_MISMATCH,
                                                  "response chunk checksum mismatch");
                    } else {
                        (void) file_xfer_http_pull_commit_slice(job->xfer_id, job->offset);
                        (void) file_xfer_http_pull_finish(job->xfer_id);
                    }
                    pull_pop_front();
                } else {
                    job->headers_done = false;
                }
            }
        }
    }
}

static void start_next_pull_req(void) {
    char suffix[96];
    char url[640];
    file_pull_job_t *job;

    if (g_hc.pull_count == 0u) {
        return;
    }
    if (g_hc.pull_conn != NULL && !g_hc.pull_idle) {
        return;
    }
    job = &g_hc.pull_q[0];
    if (!file_xfer_http_pull_is_active(job->xfer_id)) {
        pull_pop_front();
        return;
    }
    if (job->expected_size > 0u && job->offset >= job->expected_size &&
        (!job->has_total || job->offset >= job->total_size)) {
        (void) file_xfer_http_pull_finish(job->xfer_id);
        pull_pop_front();
        return;
    }

    job->headers_done = false;
    opslet_snprintf(g_hc.pull_conn_xfer_id, sizeof(g_hc.pull_conn_xfer_id), "%s", job->xfer_id);
    g_hc.pull_last_ms = pal_time_ms();

    if (g_hc.pull_conn != NULL && g_hc.pull_idle && g_hc.pull_http_pfn != NULL &&
        !g_hc.pull_conn->is_closing && !g_hc.pull_conn->is_draining &&
        g_hc.pull_conn->recv.len == 0u) {
        g_hc.pull_conn->pfn = g_hc.pull_http_pfn;
        g_hc.pull_idle = false;
        g_hc.pull_reused = true;
        if (pull_send_range_req(g_hc.pull_conn, job)) {
            return;
        }
        g_hc.pull_conn = NULL;
        g_hc.pull_reused = false;
    } else if (g_hc.pull_conn != NULL) {
        g_hc.pull_conn->is_closing = 1;
        g_hc.pull_conn = NULL;
        g_hc.pull_idle = false;
    }

    opslet_snprintf(suffix, sizeof(suffix), "/v1/agent/file/%s", job->xfer_id);
    build_connect_url(suffix, url, sizeof(url));
    g_hc.pull_idle = false;
    g_hc.pull_reused = false;
    g_hc.pull_conn = mg_http_connect(g_hc.mgr, url, pull_ev_handler, NULL);
    if (g_hc.pull_conn == NULL) {
        g_hc.pull_conn_xfer_id[0] = '\0';
        g_hc.next_pull_ms = pal_time_ms() + 1000ULL;
    }
}

static int http_cli_start_file_pull(transport_channel_t *ch, const char *xfer_id,
                                    uint32_t stream_id, uint64_t expected_size,
                                    uint64_t start_offset, uint32_t chunk_size) {
    file_pull_job_t *job;
    (void) ch;

    if (g_hc.pull_count >= HTTP_CLI_PULL_QUEUE_CAP) {
        return -1;
    }
    job = &g_hc.pull_q[g_hc.pull_count++];
    memset(job, 0, sizeof(*job));
    job->active = true;
    opslet_snprintf(job->xfer_id, sizeof(job->xfer_id), "%s", xfer_id);
    job->stream_id = stream_id;
    job->expected_size = expected_size;
    job->offset = start_offset;
    job->slice_start_offset = start_offset;
    job->chunk_size = chunk_size;
    return 0;
}

static void http_cli_notify_file_get(transport_channel_t *ch, uint32_t stream_id) {
    (void) ch;
    (void) stream_id;
    if (g_hc.frames_inflight == NULL) {
        g_hc.next_frames_ms = 0u;
    }
}

static void http_cli_abort_file(transport_channel_t *ch, const char *xfer_id) {
    size_t i;
    (void) ch;
    if (xfer_id == NULL) {
        return;
    }
    for (i = 0; i < g_hc.pull_count; i++) {
        if (strcmp(g_hc.pull_q[i].xfer_id, xfer_id) == 0) {
            opslet_chacha20_wipe(&g_hc.pull_q[i].chacha);
            if (i == 0u && g_hc.pull_conn != NULL) {
                g_hc.pull_conn_xfer_id[0] = '\0';
                g_hc.pull_conn->is_closing = 1;
            }
            if (i + 1u < g_hc.pull_count) {
                memmove(&g_hc.pull_q[i], &g_hc.pull_q[i + 1u],
                        (g_hc.pull_count - i - 1u) * sizeof(file_pull_job_t));
            }
            g_hc.pull_count--;
            memset(&g_hc.pull_q[g_hc.pull_count], 0, sizeof(file_pull_job_t));
            break;
        }
    }
    if (g_hc.frames_inflight != NULL && g_hc.frames_inflight_is_file &&
        strcmp(g_hc.frames_inflight_xfer_id, xfer_id) == 0) {
        frames_release_inflight();
        g_hc.frames_skew_retried = false;
        g_hc.frames_handled = true;
        g_hc.next_frames_ms = 0u;
        if (g_hc.frames_conn != NULL && !g_hc.frames_idle) {
            g_hc.frames_conn->is_closing = 1;
            g_hc.frames_conn = NULL;
            g_hc.frames_reused = false;
        }
    }
}
#endif /* OPSLET_ENABLE_FILE_XFER */

/* =========================================================================
 * Transport channel interface
 * ========================================================================= */

static int http_cli_send_ctrl(transport_channel_t *ch, const char *json_str, size_t len) {
    char *copy;
    (void) ch;

    if (json_str == NULL || len == 0u || g_hc.reply_count >= HTTP_CLI_REPLY_QUEUE_CAP) {
        return -1;
    }
    copy = (char *) malloc(len + 1u);
    if (copy == NULL) {
        return -1;
    }
    memcpy(copy, json_str, len);
    copy[len] = '\0';
    g_hc.reply_q[g_hc.reply_count].json = copy;
    g_hc.reply_q[g_hc.reply_count].len = len;
    g_hc.reply_count++;
    return 0;
}

static int http_cli_send_frame(transport_channel_t *ch, const opslet_frame_hdr_t *hdr,
                               const void *payload) {
    size_t frame_sz;
    size_t written = 0u;
    (void) ch;

    if (hdr == NULL || hdr->len > OPSLET_MAX_FRAME_PAYLOAD ||
        (hdr->len > 0u && payload == NULL)) {
        return -1;
    }
    frame_sz = OPSLET_FRAME_HDR_SIZE + (size_t) hdr->len;
    if (g_hc.frames_len + frame_sz > g_hc.frames_cap) {
        size_t ncap = (g_hc.frames_cap == 0u) ? 32768u : g_hc.frames_cap;
        uint8_t *nb;
        while (ncap < g_hc.frames_len + frame_sz) {
            ncap *= 2u;
        }
        if (ncap > 512u * 1024u) {
            return -1;
        }
        nb = (uint8_t *) realloc(g_hc.frames_buf, ncap);
        if (nb == NULL) {
            return -1;
        }
        g_hc.frames_buf = nb;
        g_hc.frames_cap = ncap;
    }

    if (opslet_frame_encode(hdr, payload, g_hc.frames_buf + g_hc.frames_len,
                            g_hc.frames_cap - g_hc.frames_len, &written) != OPSLET_OK) {
        return -1;
    }
    if (g_hc.frames_len == 0u) {
        g_hc.frames_first_ms = pal_time_ms();
    }
    g_hc.frames_len += written;
    if ((hdr->flags & (OPSLET_FLAG_EOF | OPSLET_FLAG_ERR)) != 0u) {
        g_hc.frames_force_flush = true;
    }
    return 0;
}

static bool http_cli_can_write(transport_channel_t *ch) {
    (void) ch;
    if ((g_hc.frames_conn != NULL && !g_hc.frames_idle) || g_hc.frames_inflight != NULL) {
        return g_hc.frames_len < 32768u;
    }
    return g_hc.frames_len < 65536u;
}

static int http_client_init(struct mg_mgr *mgr, const opslet_config_t *cfg) {
    size_t blen;

    memset(&g_hc, 0, sizeof(g_hc));
    g_hc.mgr = mgr;
    g_hc.cfg = cfg;
    g_hc.idle_interval_ms = (cfg->poll_interval_ms >= 100u) ? cfg->poll_interval_ms : 60000u;
    g_hc.poll_backoff_ms = HTTP_CLI_RETRY_MIN_MS;
    g_hc.reply_backoff_ms = HTTP_CLI_RETRY_MIN_MS;

    opslet_snprintf(g_hc.base_url, sizeof(g_hc.base_url), "%s", cfg->console_url);
    blen = strlen(g_hc.base_url);
    while (blen > 0u && g_hc.base_url[blen - 1u] == '/') {
        g_hc.base_url[--blen] = '\0';
    }
    opslet_snprintf(g_hc.connect_base_url, sizeof(g_hc.connect_base_url), "%s", g_hc.base_url);
    {
        struct mg_str host = mg_url_host(g_hc.base_url);
        g_hc.use_host_dns = (cfg->dns_server[0] == '\0') &&
                            !opslet_dns_host_is_literal(host.buf, host.len);
        g_hc.dns_ready = !g_hc.use_host_dns;
    }

    g_hc.ch.kind = TRANSPORT_CH_HTTP_CLI;
    g_hc.ch.can_stream = true;
    g_hc.ch.default_stream = true;
    g_hc.ch.use_http_xfer = true;
    g_hc.ch.impl = &g_hc;
    g_hc.ch.send_ctrl = http_cli_send_ctrl;
    g_hc.ch.send_frame = http_cli_send_frame;
    g_hc.ch.can_write = http_cli_can_write;
#if OPSLET_ENABLE_FILE_XFER
    g_hc.ch.start_http_file_pull = http_cli_start_file_pull;
    g_hc.ch.notify_http_file_get = http_cli_notify_file_get;
    g_hc.ch.abort_http_file = http_cli_abort_file;
#endif

    if (transport_mgr_register_channel(&g_hc.ch) == 0u) {
        return -1;
    }

    g_hc.next_poll_ms = pal_time_ms();
    OPSLET_LOGI("http-cli", "reverse HTTP client initialized url=%s poll_ms=%u",
                http_cli_url_redacted(), (unsigned) g_hc.idle_interval_ms);
    return 0;
}

static bool http_cli_ensure_dns(uint64_t now_ms) {
    if (!g_hc.use_host_dns) {
        return true;
    }
    if (g_hc.dns_req != NULL) {
        char ip[64];
        char err[128];
        opslet_dns_state_t st = opslet_dns_poll(g_hc.dns_req, now_ms,
                                                ip, sizeof(ip), err, sizeof(err));
        if (st == OPSLET_DNS_PENDING) {
            return false;
        }
        opslet_dns_cancel(g_hc.dns_req);
        g_hc.dns_req = NULL;
        if (st == OPSLET_DNS_OK &&
            opslet_url_replace_host(g_hc.base_url, ip,
                                    g_hc.connect_base_url, sizeof(g_hc.connect_base_url)) == 0) {
            g_hc.dns_ready = true;
            g_hc.dns_expire_ms = now_ms + HTTP_CLI_DNS_TTL_MS;
            g_hc.dns_retry_ms = 0u;
            OPSLET_LOGD("http-cli", "dns resolved url=%s ip=%s ttl_ms=%llu",
                        http_cli_url_redacted(), ip,
                        (unsigned long long) HTTP_CLI_DNS_TTL_MS);
            return true;
        }
        g_hc.dns_ready = false;
        OPSLET_LOGW("http-cli", "dns resolution failed url=%s reason=%s",
                    http_cli_url_redacted(), err[0] != '\0' ? err : "unknown");
        poll_schedule_backoff(now_ms);
        g_hc.dns_retry_ms = g_hc.next_poll_ms;
        return false;
    }
    if (!g_hc.dns_ready || now_ms >= g_hc.dns_expire_ms) {
        struct mg_str host;
        if (!g_hc.dns_ready && now_ms < g_hc.dns_retry_ms) {
            return false;
        }
        g_hc.dns_ready = false;
        host = mg_url_host(g_hc.base_url);
        g_hc.dns_req = opslet_dns_start(host.buf, host.len, HTTP_CLI_REQ_TIMEOUT_MS);
        if (g_hc.dns_req == NULL) {
            poll_schedule_backoff(now_ms);
            g_hc.dns_retry_ms = g_hc.next_poll_ms;
            return false;
        }
        return false;
    }
    return true;
}

/* Periodic HTTP client scheduler: guards against stalled sub-connections,
 * refreshes cached OS DNS resolution, and drives poll, reply, frames, and
 * reverse-HTTP file pull queues in order. */
static void http_client_tick(uint64_t now_ms) {
    if (g_hc.shutting_down) {
        return;
    }
    /* 0. Guard against hung HTTP sub-connections */
    if (g_hc.poll_conn != NULL && now_ms >= g_hc.poll_last_ms &&
        (now_ms - g_hc.poll_last_ms) >= HTTP_CLI_POLL_TIMEOUT_MS) {
        g_hc.poll_conn->is_closing = 1;
    }
    if (g_hc.reply_conn != NULL && now_ms >= g_hc.reply_last_ms &&
        (now_ms - g_hc.reply_last_ms) >= HTTP_CLI_REQ_TIMEOUT_MS) {
        g_hc.reply_conn->is_closing = 1;
    }
    if (g_hc.frames_conn != NULL) {
        if (g_hc.frames_idle) {
            if (now_ms >= g_hc.frames_idle_since_ms &&
                (now_ms - g_hc.frames_idle_since_ms) >= HTTP_CLI_KEEPALIVE_MS) {
                g_hc.frames_conn->is_closing = 1;
            }
        } else if (now_ms >= g_hc.frames_last_ms &&
                   (now_ms - g_hc.frames_last_ms) >= HTTP_CLI_REQ_TIMEOUT_MS) {
            g_hc.frames_conn->is_closing = 1;
        }
    }
    if (g_hc.pull_conn != NULL) {
        if (g_hc.pull_idle) {
            if (now_ms >= g_hc.pull_idle_since_ms &&
                (now_ms - g_hc.pull_idle_since_ms) >= HTTP_CLI_KEEPALIVE_MS) {
                g_hc.pull_conn->is_closing = 1;
            }
        } else if (now_ms >= g_hc.pull_last_ms &&
                   (now_ms - g_hc.pull_last_ms) >= HTTP_CLI_REQ_TIMEOUT_MS) {
            if (pull_conn_matches_front()) {
                g_hc.pull_q[0].net_err = true;
            }
            g_hc.pull_conn->is_closing = 1;
        }
    }

    /* 0.5 Resolve console hostname via OS resolver when no explicit --dns override */
    if (!http_cli_ensure_dns(now_ms)) {
        return;
    }

    /* While draining for reload, freeze poll/frames/pull and only flush pending replies */
    if (g_hc.draining) {
        if (g_hc.reply_conn == NULL && g_hc.reply_count > 0u && now_ms >= g_hc.next_reply_ms) {
            start_reply_req();
        }
        return;
    }

    /* 1. Drive poll loop */
    if (g_hc.poll_conn == NULL && now_ms >= g_hc.next_poll_ms) {
        start_poll_req();
    }

    /* 2. Flush pending JSON replies/events */
    if (g_hc.reply_conn == NULL && g_hc.reply_count > 0u && now_ms >= g_hc.next_reply_ms) {
        start_reply_req();
    }

    /* 3. Flush binary frames or pump reverse-HTTP file GET batch */
    if ((g_hc.frames_conn == NULL || g_hc.frames_idle) && now_ms >= g_hc.next_frames_ms) {
        if (g_hc.frames_inflight != NULL) {
            /* Retry previously failed exec/file frame batch before sending newer frames */
            start_frames_post(g_hc.frames_inflight, g_hc.frames_inflight_len,
                              g_hc.frames_inflight_is_file,
                              g_hc.frames_inflight_xfer_id,
                              g_hc.frames_inflight_stream,
                              g_hc.frames_inflight_last_seq,
                              g_hc.frames_inflight_eof);
        } else {
            bool flush_exec = (g_hc.frames_len > 0u) &&
                              (g_hc.frames_len >= HTTP_CLI_FRAME_FLUSH_SZ ||
                               g_hc.frames_force_flush ||
                               (now_ms >= g_hc.frames_first_ms &&
                                (now_ms - g_hc.frames_first_ms) >= HTTP_CLI_FRAME_FLUSH_MS));
            if (flush_exec) {
                uint8_t *buf = g_hc.frames_buf;
                size_t len = g_hc.frames_len;
                g_hc.frames_buf = NULL;
                g_hc.frames_len = 0u;
                g_hc.frames_cap = 0u;
                g_hc.frames_force_flush = false;
                g_hc.frames_retries = 0u;
                start_frames_post(buf, len, false, NULL, 0u, 0u, false);
            }
#if OPSLET_ENABLE_FILE_XFER
            else if (g_hc.reply_conn == NULL && g_hc.reply_count == 0u) {
                /* Send file GET chunks after init reply has been delivered to console */
                uint8_t *batch = NULL;
                size_t blen = 0u;
                char xfer_id[32];
                uint32_t sid = 0u;
                uint32_t lseq = 0u;
                bool eof = false;
                size_t max_bytes = (size_t) pull_range_size();
                int n;
                xfer_id[0] = '\0';
                n = file_xfer_http_get_next_batch(&batch, &blen, xfer_id, sizeof(xfer_id),
                                                  &sid, &lseq, &eof, max_bytes);
                if (n > 0 && batch != NULL) {
                    g_hc.frames_retries = 0u;
                    start_frames_post(batch, blen, true, xfer_id, sid, lseq, eof);
                }
            }
#endif
        }
    }

    /* 4. Drive reverse-HTTP file PUT pull (after init reply is sent) */
#if OPSLET_ENABLE_FILE_XFER
    if ((g_hc.pull_conn == NULL || g_hc.pull_idle) && g_hc.pull_count > 0u &&
        g_hc.reply_conn == NULL && g_hc.reply_count == 0u &&
        now_ms >= g_hc.next_pull_ms) {
        start_next_pull_req();
    }
#endif
}

static void http_client_begin_drain(uint64_t reload_ch_id) {
    (void) reload_ch_id;
    g_hc.draining = true;
    g_hc.next_reply_ms = 0u;
    if (g_hc.poll_conn != NULL) {
        g_hc.poll_conn->is_closing = 1;
        g_hc.poll_conn->pfn = NULL;
    }
    if (g_hc.frames_conn != NULL) {
        g_hc.frames_conn->is_closing = 1;
        g_hc.frames_conn->pfn = NULL;
    }
    if (g_hc.pull_conn != NULL) {
        g_hc.pull_conn->is_closing = 1;
        g_hc.pull_conn->pfn = NULL;
    }
}

static bool http_client_is_drained(bool *out_is_rev_http) {
    if (g_hc.reply_count > 0u || g_hc.reply_conn != NULL) {
        if (out_is_rev_http != NULL) {
            *out_is_rev_http = true;
        }
        return false;
    }
    if (out_is_rev_http != NULL) {
        *out_is_rev_http = false;
    }
    return true;
}

static void http_client_stop_ingress(void) {
    g_hc.shutting_down = true;
    g_hc.draining = true;
    if (g_hc.poll_conn != NULL) {
        g_hc.poll_conn->is_closing = 1;
        g_hc.poll_conn->pfn = NULL;
    }
    if (g_hc.reply_conn != NULL) {
        g_hc.reply_conn->is_closing = 1;
        g_hc.reply_conn->pfn = NULL;
    }
    if (g_hc.frames_conn != NULL) {
        g_hc.frames_conn->is_closing = 1;
        g_hc.frames_conn->pfn = NULL;
    }
    if (g_hc.pull_conn != NULL) {
        g_hc.pull_conn->is_closing = 1;
        g_hc.pull_conn->pfn = NULL;
    }
}

static void http_client_shutdown(void) {
    size_t i;

    http_client_stop_ingress();
    if (g_hc.dns_req != NULL) {
        opslet_dns_cancel(g_hc.dns_req);
        g_hc.dns_req = NULL;
    }
    if (g_hc.ch.id != 0u) {
        transport_mgr_unregister_channel(g_hc.ch.id, true);
    }
    if (g_hc.poll_conn != NULL) g_hc.poll_conn->is_closing = 1;
    if (g_hc.reply_conn != NULL) g_hc.reply_conn->is_closing = 1;
    if (g_hc.frames_conn != NULL) g_hc.frames_conn->is_closing = 1;
    if (g_hc.pull_conn != NULL) g_hc.pull_conn->is_closing = 1;

    free(g_hc.poll_req_body);
    free(g_hc.reply_req_body);
    free(g_hc.frames_buf);
    free(g_hc.frames_inflight);
    for (i = 0; i < g_hc.reply_count; i++) {
        free(g_hc.reply_q[i].json);
    }
#if OPSLET_ENABLE_FILE_XFER
    for (i = 0; i < g_hc.pull_count; i++) {
        opslet_chacha20_wipe(&g_hc.pull_q[i].chacha);
    }
#endif
    memset(&g_hc, 0, sizeof(g_hc));
}

const transport_ops_t g_http_client_ops = {
    http_client_init,
    http_client_tick,
    http_client_shutdown,
    http_client_begin_drain,
    http_client_is_drained,
    http_client_stop_ingress,
};
