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

#include "file/file_http.h"

#include "dispatcher.h"
#include "file/file_xfer.h"
#include "opslet/fmt.h"
#include "opslet/config_defs.h"
#include "opslet/hash.h"
#include "opslet/http_chunk.h"
#include "opslet/pal.h"
#include "opslet/protocol.h"
#include "opslet/sec.h"
#include "opslet/util.h"
#include "transport/http_ingress.h"
#include "transport/transport_mgr.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FILE_HTTP_SEND_HIGH_WATER    32768u
#define FILE_HTTP_READ_CHUNK         16384u
#define FILE_HTTP_PREHASH_STEP       (256u * 1024u)
#define FILE_HTTP_IDLE_MS            30000ULL
#define FILE_HTTP_PREHASH_MAX        (64ULL * 1024ULL * 1024ULL)

typedef enum {
    FILE_HTTP_NONE = 0,
    FILE_HTTP_PUT  = 1,
    FILE_HTTP_GET  = 2,
} file_http_kind_t;

struct file_http_conn {
    file_http_kind_t             kind;
    FILE                        *fp;
    uint64_t                     last_active_ms;
    bool                         has_req_ctx;
    opslet_sec_http_req_ctx_t    req_ctx;

    /* Segmented PUT state */
    bool                         put_seg_active;
    char                         upload_id[33];
    file_put_handle_t            put_h;
    char                         expected_sha256[65];
    uint64_t                     seg_offset;
    uint32_t                     seg_size;
    bool                         has_expected_total_size;
    uint64_t                     expected_total_size;
    uint64_t                     max_file_size;
    bool                         is_chunked;
    bool                         size_exceeded;
    uint64_t                     content_length;
    uint64_t                     bytes_received;
    opslet_sha256_t              sha_ctx;
    opslet_http_chunk_decoder_t  chunk_dec;

    /* GET state */
    bool                         get_prehashing;
    bool                         get_is_partial;
    uint64_t                     get_rstart;
    uint64_t                     get_rend;
    uint64_t                     get_fsize;
    uint64_t                     get_fmtime_ms;
    uint64_t                     get_send_len;
    uint64_t                     get_hash_remaining;
    uint64_t                     get_remaining;

    /* HTTP payload encryption state (PUT decrypt / GET prehash+send encrypt) */
    bool                         crypto_active;
    opslet_chacha20_ctx_t        chacha;
    uint8_t                      get_key[OPSLET_SEC_KEY_SIZE];
    uint8_t                      get_nonce[OPSLET_SEC_AEAD_NONCE_SIZE];
    char                         get_resp_nonce[33];
};

/* Event-loop single-threaded scratch buffers to avoid large stack frames on embedded targets */
static uint8_t                   s_io_buf[FILE_HTTP_READ_CHUNK];
static opslet_sec_http_req_ctx_t s_put_req_ctx;

static void send_json_reply_close(struct mg_connection *c, int http_status,
                                  const opslet_sec_http_req_ctx_t *req_ctx,
                                  bool include_server_ts,
                                  const char *json_body) {
    http_server_reply_json_signed(c, http_status, req_ctx, include_server_ts,
                                  json_body, strlen(json_body), true);
    http_ingress_drain_and_detach(c);
}

static void send_err_reply(struct mg_connection *c, int http_status,
                           const opslet_sec_http_req_ctx_t *req_ctx,
                           bool include_server_ts,
                           int err_code, const char *msg, bool close_conn) {
    char body[320];
    opslet_snprintf(body, sizeof(body),
             "{\"v\":1,\"err\":{\"code\":%d,\"msg\":\"%s\"}}",
             err_code, msg != NULL ? msg : opslet_err_name(err_code));
    http_server_reply_json_signed(c, http_status, req_ctx, include_server_ts,
                                  body, strlen(body), close_conn);
    if (close_conn) {
        http_ingress_drain_and_detach(c);
    }
}

static void send_err_reply_close(struct mg_connection *c, int http_status,
                                 const opslet_sec_http_req_ctx_t *req_ctx,
                                 bool include_server_ts,
                                 int err_code, const char *msg) {
    send_err_reply(c, http_status, req_ctx, include_server_ts, err_code, msg, true);
}

static bool file_http_json_opt_ok(struct mg_connection *c,
                                  const opslet_sec_http_req_ctx_t *req_ctx,
                                  int rc, const char *field) {
    char msg[96];
    if (rc == OPSLET_OK || rc == OPSLET_E_NOT_FOUND) {
        return true;
    }
    opslet_snprintf(msg, sizeof(msg), "invalid %s", field);
    send_err_reply(c, 400, req_ctx, false, OPSLET_ERR_BAD_REQUEST, msg, false);
    return false;
}

static int map_xfer_err_to_http(int rc) {
    switch (rc) {
        case OPSLET_ERR_CONFLICT:          return 409;
        case OPSLET_ERR_FORBIDDEN:         return 403;
        case OPSLET_ERR_NOT_FOUND:         return 404;
        case OPSLET_ERR_BUSY:              return 429;
        case OPSLET_ERR_BAD_REQUEST:       return 400;
        case OPSLET_ERR_CHECKSUM_MISMATCH: return 422;
        default:                           return 500;
    }
}

static size_t g_prehash_active = 0u;

static void prehash_set_active(file_http_conn_t *st, bool active) {
    if (st == NULL || st->get_prehashing == active) {
        return;
    }
    st->get_prehashing = active;
    if (active) {
        g_prehash_active++;
    } else if (g_prehash_active > 0u) {
        g_prehash_active--;
    }
}

bool file_http_has_prehash_pending(void) {
    return g_prehash_active > 0u;
}

static void free_http_conn(file_http_conn_t **slot) {
    file_http_conn_t *st;
    if (slot == NULL || *slot == NULL) {
        return;
    }
    st = *slot;
    prehash_set_active(st, false);
    if (st->kind == FILE_HTTP_PUT) {
        if (st->put_seg_active) {
            /* Roll back uncommitted segment bytes, preserving .tmp for resume */
            file_xfer_http_upload_end_seg(st->upload_id, &st->put_h, false, st->seg_offset);
            st->put_seg_active = false;
            st->fp = NULL;
        }
    } else {
        if (st->fp != NULL) {
            fclose(st->fp);
            st->fp = NULL;
        }
        if (st->kind != FILE_HTTP_NONE) {
            file_xfer_http_slot_release();
        }
    }
    opslet_chacha20_wipe(&st->chacha);
    opslet_sec_wipe(st->get_key, sizeof(st->get_key));
    opslet_sec_wipe(st->get_nonce, sizeof(st->get_nonce));
    free(st);
    *slot = NULL;
}

/* =========================================================================
 * Unified segmented HTTP upload API
 * ========================================================================= */

bool file_http_is_upload_seg_uri(struct mg_str uri, char *upload_id_out, size_t cap) {
    const char *prefix = "/v1/file/upload/";
    size_t plen = strlen(prefix);
    size_t mid;
    size_t i;

    if (uri.len <= plen || memcmp(uri.buf, prefix, plen) != 0) {
        return false;
    }
    mid = uri.len - plen;
    if (mid == 0u || mid > 32u || memchr(uri.buf + plen, '/', mid) != NULL) {
        return false;
    }
    if (mid == 4u && memcmp(uri.buf + plen, "init", 4u) == 0) {
        return false;
    }
    for (i = 0u; i < mid; i++) {
        unsigned char ch = (unsigned char) uri.buf[plen + i];
        if (!isalnum(ch) && ch != '-' && ch != '_') {
            return false;
        }
    }
    if (upload_id_out != NULL && cap > 0u) {
        if (mid >= cap) {
            return false;
        }
        memcpy(upload_id_out, uri.buf + plen, mid);
        upload_id_out[mid] = '\0';
    }
    return true;
}

void file_http_handle_upload_init(struct mg_connection *c, const char *req_body, size_t req_body_len,
                                  const opslet_sec_http_req_ctx_t *req_ctx) {
    char path_raw[1024];
    char resume_id_in[33];
    bool has_size = false;
    uint64_t size = 0u;
    uint64_t mtime_ms = 0u;
    uint32_t mode_val = 0u;
    bool has_mode = false;
    bool overwrite = true;
    uint32_t seg_size_req = 0u;
    char upload_id[33];
    uint64_t out_offset = 0u;
    uint32_t out_seg_size = 0u;
    char err_msg[128];
    int jrc;
    int rc;
    char body[256];

    path_raw[0] = '\0';
    resume_id_in[0] = '\0';
    err_msg[0] = '\0';

    if (opslet_json_get_str(req_body, req_body_len, "path", path_raw, sizeof(path_raw)) != OPSLET_OK ||
        path_raw[0] == '\0') {
        send_err_reply(c, 400, req_ctx, false, OPSLET_ERR_BAD_REQUEST, "path is required", false);
        return;
    }
    jrc = opslet_json_get_u64(req_body, req_body_len, "size", &size);
    if (!file_http_json_opt_ok(c, req_ctx, jrc, "size")) {
        return;
    }
    if (jrc == OPSLET_OK) {
        has_size = true;
    }
    jrc = opslet_json_get_u64(req_body, req_body_len, "mtime_ms", &mtime_ms);
    if (!file_http_json_opt_ok(c, req_ctx, jrc, "mtime_ms")) {
        return;
    }
    jrc = opslet_json_get_u32(req_body, req_body_len, "mode", &mode_val);
    if (!file_http_json_opt_ok(c, req_ctx, jrc, "mode")) {
        return;
    }
    if (jrc == OPSLET_OK) {
        has_mode = true;
    }
    jrc = opslet_json_get_bool(req_body, req_body_len, "overwrite", &overwrite);
    if (!file_http_json_opt_ok(c, req_ctx, jrc, "overwrite")) {
        return;
    }
    jrc = opslet_json_get_u32(req_body, req_body_len, "segment_size", &seg_size_req);
    if (!file_http_json_opt_ok(c, req_ctx, jrc, "segment_size")) {
        return;
    }
    jrc = opslet_json_get_str(req_body, req_body_len, "resume_id",
                              resume_id_in, sizeof(resume_id_in));
    if (!file_http_json_opt_ok(c, req_ctx, jrc, "resume_id")) {
        return;
    }

    rc = file_xfer_http_upload_init(path_raw, has_size, size, mtime_ms, has_mode, mode_val, overwrite,
                                    seg_size_req, resume_id_in[0] != '\0' ? resume_id_in : NULL,
                                    upload_id, &out_offset, &out_seg_size,
                                    err_msg, sizeof(err_msg));
    if (rc != OPSLET_ERR_OK) {
        send_err_reply(c, map_xfer_err_to_http(rc), req_ctx, false, rc,
                       err_msg[0] != '\0' ? err_msg : opslet_err_name(rc), false);
        return;
    }

    opslet_snprintf(body, sizeof(body),
             "{\"v\":1,\"upload_id\":\"%s\",\"resume_id\":\"%s\",\"offset\":%llu,\"segment_size\":%u}",
             upload_id, upload_id, (unsigned long long) out_offset, (unsigned) out_seg_size);
    http_server_reply_json_signed(c, 200, req_ctx, false, body, strlen(body), false);
}

void file_http_handle_upload_commit(struct mg_connection *c, const char *req_body, size_t req_body_len,
                                    const opslet_sec_http_req_ctx_t *req_ctx,
                                    const char *upload_id) {
    uint64_t final_size = 0u;
    uint64_t final_mtime_ms = 0u;
    bool has_mtime = false;
    uint64_t out_size = 0u;
    char err_msg[128];
    int jrc;
    int rc;
    char body[160];

    err_msg[0] = '\0';
    if (opslet_json_get_u64(req_body, req_body_len, "size", &final_size) != OPSLET_OK) {
        send_err_reply(c, 400, req_ctx, false, OPSLET_ERR_BAD_REQUEST, "size is required", false);
        return;
    }
    jrc = opslet_json_get_u64(req_body, req_body_len, "mtime_ms", &final_mtime_ms);
    if (!file_http_json_opt_ok(c, req_ctx, jrc, "mtime_ms")) {
        return;
    }
    if (jrc == OPSLET_OK) {
        has_mtime = true;
    }

    rc = file_xfer_http_upload_commit(upload_id, final_size, has_mtime, final_mtime_ms,
                                      &out_size, err_msg, sizeof(err_msg));
    if (rc != OPSLET_ERR_OK) {
        send_err_reply(c, map_xfer_err_to_http(rc), req_ctx, false, rc,
                       err_msg[0] != '\0' ? err_msg : opslet_err_name(rc), false);
        return;
    }

    opslet_snprintf(body, sizeof(body), "{\"v\":1,\"size\":%llu}", (unsigned long long) out_size);
    http_server_reply_json_signed(c, 200, req_ctx, false, body, strlen(body), false);
}

void file_http_handle_upload_abort(struct mg_connection *c,
                                   const opslet_sec_http_req_ctx_t *req_ctx,
                                   const char *upload_id) {
    int rc = file_xfer_http_upload_abort(upload_id);
    if (rc != OPSLET_ERR_OK) {
        send_err_reply(c, map_xfer_err_to_http(rc), req_ctx, false, rc,
                       "upload session not found", false);
        return;
    }
    {
        const char *body = "{\"v\":1,\"ok\":true}";
        http_server_reply_json_signed(c, 200, req_ctx, false, body, strlen(body), false);
    }
}

/* Finalize an uploaded segment: verify per-segment SHA-256, advance confirmed_offset
 * on success, or truncate back to seg_offset on mismatch. */
static void finish_put_seg(struct mg_connection *c, file_http_conn_t **slot) {
    file_http_conn_t *st = *slot;
    const opslet_sec_http_req_ctx_t *rctx = st->has_req_ctx ? &st->req_ctx : NULL;
    char actual_sha[65];
    char body[160];
    uint64_t new_offset;

    if (st->bytes_received == 0u) {
        file_xfer_http_upload_end_seg(st->upload_id, &st->put_h, false, st->seg_offset);
        st->put_seg_active = false;
        st->fp = NULL;
        send_err_reply_close(c, 400, rctx, false, OPSLET_ERR_BAD_REQUEST, "invalid segment length");
        free_http_conn(slot);
        return;
    }

    opslet_sha256_final_hex(&st->sha_ctx, actual_sha);

    if (!opslet_sha256_equal_hex(actual_sha, st->expected_sha256)) {
        OPSLET_LOGW("file", "upload seg checksum mismatch conn=%llu id=%s offset=%llu len=%llu",
                    (unsigned long long) c->id, st->upload_id,
                    (unsigned long long) st->seg_offset,
                    (unsigned long long) st->bytes_received);
        file_xfer_http_upload_end_seg(st->upload_id, &st->put_h, false, st->seg_offset);
        st->put_seg_active = false;
        st->fp = NULL;
        send_err_reply_close(c, 422, rctx, false, OPSLET_ERR_CHECKSUM_MISMATCH,
                             "segment checksum mismatch");
        free_http_conn(slot);
        return;
    }

    new_offset = st->seg_offset + st->bytes_received;
    if (file_xfer_http_upload_end_seg(st->upload_id, &st->put_h, true, new_offset) != 0) {
        st->put_seg_active = false;
        st->fp = NULL;
        send_err_reply_close(c, 500, rctx, false, OPSLET_ERR_INTERNAL_ERROR, "disk flush error");
        free_http_conn(slot);
        return;
    }
    st->put_seg_active = false;
    st->fp = NULL;

    opslet_snprintf(body, sizeof(body), "{\"v\":1,\"offset\":%llu}", (unsigned long long) new_offset);
    OPSLET_LOGD("file", "upload seg ok proto=http conn=%llu id=%s offset=%llu",
                (unsigned long long) c->id, st->upload_id, (unsigned long long) new_offset);
    send_json_reply_close(c, 200, rctx, false, body);
    free_http_conn(slot);
}

static bool put_seg_check_bounds(file_http_conn_t *st, size_t add_len) {
    if ((uint64_t) add_len > (uint64_t) st->seg_size ||
        st->bytes_received > (uint64_t) st->seg_size - (uint64_t) add_len) {
        return false;
    }
    if (st->max_file_size > 0u) {
        uint64_t cur_end = st->seg_offset + st->bytes_received;
        if ((uint64_t) add_len > st->max_file_size ||
            cur_end > st->max_file_size - (uint64_t) add_len) {
            return false;
        }
    }
    if (st->has_expected_total_size) {
        uint64_t cur_end = st->seg_offset + st->bytes_received;
        if ((uint64_t) add_len > st->expected_total_size ||
            cur_end > st->expected_total_size - (uint64_t) add_len) {
            return false;
        }
    }
    return true;
}

static int put_write_wire_bytes(file_http_conn_t *st, const uint8_t *data, size_t len) {
    opslet_sha256_update(&st->sha_ctx, data, len);
    if (!st->crypto_active) {
        return (fwrite(data, 1, len, st->fp) == len) ? 0 : -1;
    }
    {
        size_t off = 0u;
        while (off < len) {
            size_t chunk = len - off;
            if (chunk > sizeof(s_io_buf)) {
                chunk = sizeof(s_io_buf);
            }
            if (opslet_chacha20_update(&st->chacha, data + off, s_io_buf, chunk) != 0) {
                return -1;
            }
            if (fwrite(s_io_buf, 1, chunk, st->fp) != chunk) {
                return -1;
            }
            off += chunk;
        }
    }
    return 0;
}

static int file_http_put_chunk_cb(void *ctx, const uint8_t *data, size_t len) {
    file_http_conn_t *st = (file_http_conn_t *) ctx;
    if (!put_seg_check_bounds(st, len)) {
        st->size_exceeded = true;
        return -1;
    }
    if (put_write_wire_bytes(st, data, len) != 0) {
        return -1;
    }
    st->bytes_received += (uint64_t) len;
    return 0;
}

static void process_put_chunked(struct mg_connection *c, file_http_conn_t **slot) {
    file_http_conn_t *st = *slot;
    const opslet_sec_http_req_ctx_t *rctx = st->has_req_ctx ? &st->req_ctx : NULL;
    size_t consumed = 0u;
    const char *err_msg = NULL;
    opslet_http_chunk_rc_t rc;

    rc = opslet_http_chunk_feed(&st->chunk_dec, c->recv.buf, c->recv.len,
                                &consumed, file_http_put_chunk_cb, st, &err_msg);
    if (consumed > 0u) {
        mg_iobuf_del(&c->recv, 0, consumed);
    }
    if (rc == OPSLET_CHUNK_ERR_PROTO) {
        send_err_reply_close(c, 400, rctx, false, OPSLET_ERR_BAD_REQUEST,
                             err_msg != NULL ? err_msg : "malformed chunk");
        free_http_conn(slot);
        return;
    }
    if (rc == OPSLET_CHUNK_ERR_CB) {
        if (st->size_exceeded) {
            send_err_reply_close(c, 413, rctx, false, OPSLET_ERR_BAD_REQUEST,
                                 "segment exceeds size limit");
        } else {
            send_err_reply_close(c, 500, rctx, false, OPSLET_ERR_INTERNAL_ERROR,
                                 "disk write error");
        }
        free_http_conn(slot);
        return;
    }
    if (rc == OPSLET_CHUNK_DONE_RC) {
        c->recv.len = 0u;
        finish_put_seg(c, slot);
    }
}

static void process_put_recv(struct mg_connection *c, file_http_conn_t **slot) {
    file_http_conn_t *st = *slot;
    if (st == NULL || st->kind != FILE_HTTP_PUT) {
        return;
    }

    st->last_active_ms = pal_time_ms();

    if (st->is_chunked) {
        process_put_chunked(c, slot);
        return;
    }

    if (c->recv.len > 0u && st->bytes_received < st->content_length) {
        uint64_t rem = st->content_length - st->bytes_received;
        size_t take = (c->recv.len < rem) ? c->recv.len : (size_t) rem;
        if (!put_seg_check_bounds(st, take)) {
            const opslet_sec_http_req_ctx_t *rctx = st->has_req_ctx ? &st->req_ctx : NULL;
            c->recv.len = 0u;
            send_err_reply_close(c, 413, rctx, false, OPSLET_ERR_BAD_REQUEST,
                                 "segment exceeds size limit");
            free_http_conn(slot);
            return;
        }
        if (put_write_wire_bytes(st, c->recv.buf, take) != 0) {
            const opslet_sec_http_req_ctx_t *rctx = st->has_req_ctx ? &st->req_ctx : NULL;
            send_err_reply_close(c, 500, rctx, false, OPSLET_ERR_INTERNAL_ERROR, "disk write error");
            free_http_conn(slot);
            return;
        }
        st->bytes_received += (uint64_t) take;
        mg_iobuf_del(&c->recv, 0, take);
    }

    if (st->bytes_received >= st->content_length) {
        c->recv.len = 0u;
        finish_put_seg(c, slot);
    }
}

/* Intercept PUT /v1/file/upload/{upload_id}?offset=<u64> at MG_EV_HTTP_HDRS so
 * multi-MB upload segments stream directly to the session's .tmp file without
 * buffering the segment body in RAM. */
bool file_http_try_start_put(struct mg_connection *c, struct mg_http_message *hm,
                             file_http_conn_t **slot) {
    const opslet_config_t *cfg = dispatcher_config();
    const opslet_sec_http_req_ctx_t *rctx = NULL;
    opslet_sec_http_rc_t auth_rc;
    char upload_id[33];
    char offset_buf[32];
    char sha_buf[65];
    uint64_t offset_val = 0u;
    bool has_cl = false;
    bool has_te = false;
    bool is_chunked = false;
    uint64_t content_len = 0u;
    struct mg_str *exp;
    bool send_100_continue = false;
    int hdr_rc;
    int qrc;
    int begin_rc;
    size_t qlen = 0u;
    file_put_handle_t put_h;
    uint64_t confirmed_offset = 0u;
    uint32_t seg_size = 0u;
    bool has_expected_size = false;
    uint64_t expected_size = 0u;
    char err_msg[128];
    file_http_conn_t *st;
    size_t head_ofs;
    size_t del_len;

    if (hm == NULL || slot == NULL) {
        return false;
    }
    if (mg_strcasecmp(hm->method, mg_str("PUT")) != 0 ||
        !file_http_is_upload_seg_uri(hm->uri, upload_id, sizeof(upload_id))) {
        return false;
    }

    if (c->recv.buf == NULL || hm->head.buf == NULL ||
        (const unsigned char *) hm->head.buf < c->recv.buf) {
        return false;
    }
    head_ofs = (size_t) ((const unsigned char *) hm->head.buf - c->recv.buf);
    if (head_ofs > c->recv.len || hm->head.len == 0u ||
        hm->head.len > c->recv.len - head_ofs) {
        return false;
    }
    del_len = head_ofs + hm->head.len;

    if (c->is_draining || c->is_closing) {
        c->pfn = NULL;
        c->recv.len = 0u;
        return true;
    }

    auth_rc = dispatcher_verify_http_req(hm, false, &s_put_req_ctx);
    if (auth_rc != OPSLET_SEC_HTTP_OK) {
        const char *emsg = (auth_rc == OPSLET_SEC_HTTP_ERR_SKEW) ? "clock skew" :
                           (auth_rc == OPSLET_SEC_HTTP_ERR_REPLAY) ? "replayed nonce" :
                                                                     "unauthorized";
        const char *log_reason = (auth_rc == OPSLET_SEC_HTTP_ERR_MODE) ? "encryption mode mismatch" : emsg;
        bool sign_401 = (auth_rc == OPSLET_SEC_HTTP_ERR_SKEW ||
                         auth_rc == OPSLET_SEC_HTTP_ERR_REPLAY);
        bool include_ts = (auth_rc == OPSLET_SEC_HTTP_ERR_SKEW);
        OPSLET_LOGW("file", "auth rejected conn=%llu path=%.*s status=401 reason=%s",
                    (unsigned long long) c->id,
                    hm->uri.len > 128u ? 128 : (int) hm->uri.len, hm->uri.buf, log_reason);
        mg_iobuf_del(&c->recv, 0, del_len);
        send_err_reply_close(c, 401, sign_401 ? &s_put_req_ctx : NULL, include_ts,
                             OPSLET_ERR_UNAUTHORIZED, emsg);
        return true;
    }
    rctx = &s_put_req_ctx;

    qrc = dispatcher_get_query_var(&hm->query, "offset", offset_buf, sizeof(offset_buf), &qlen);
    if (qrc != 0 || qlen == 0u || !opslet_parse_u64_slice(offset_buf, qlen, &offset_val)) {
        mg_iobuf_del(&c->recv, 0, del_len);
        send_err_reply_close(c, 400, rctx, false, OPSLET_ERR_BAD_REQUEST,
                             "valid offset query parameter is required");
        return true;
    }

    memcpy(sha_buf, s_put_req_ctx.req_content_sha256, 65u);

    hdr_rc = dispatcher_validate_http_headers(hm, &has_cl, &content_len, &has_te, &is_chunked);
    if (hdr_rc != 0) {
        mg_iobuf_del(&c->recv, 0, del_len);
        send_err_reply_close(c, hdr_rc, rctx, false, OPSLET_ERR_BAD_REQUEST,
                             hdr_rc == 431 ? "too many HTTP headers"
                                           : "invalid Content-Length or Transfer-Encoding");
        return true;
    }

    exp = mg_http_get_header(hm, "Expect");
    if (exp != NULL && mg_strcasecmp(*exp, mg_str("100-continue")) == 0) {
        send_100_continue = true;
    }
    if (!has_te && !has_cl) {
        mg_iobuf_del(&c->recv, 0, del_len);
        send_err_reply_close(c, 411, rctx, false, OPSLET_ERR_BAD_REQUEST,
                             "Content-Length required");
        return true;
    }

    /* All hm slices parsed; detach mongoose body buffering */
    mg_iobuf_del(&c->recv, 0, del_len);

    err_msg[0] = '\0';
    memset(&put_h, 0, sizeof(put_h));
    begin_rc = file_xfer_http_upload_begin_seg(upload_id, offset_val,
                                               has_cl, has_cl ? content_len : 0u,
                                               &put_h, &confirmed_offset, &seg_size,
                                               &has_expected_size, &expected_size,
                                               err_msg, sizeof(err_msg));
    if (begin_rc != OPSLET_ERR_OK) {
        if (begin_rc == OPSLET_ERR_CONFLICT) {
            char cbody[256];
            opslet_snprintf(cbody, sizeof(cbody),
                     "{\"v\":1,\"err\":{\"code\":%d,\"msg\":\"%s\"},\"offset\":%llu}",
                     OPSLET_ERR_CONFLICT,
                     err_msg[0] != '\0' ? err_msg : "offset mismatch",
                     (unsigned long long) confirmed_offset);
            send_json_reply_close(c, 409, rctx, false, cbody);
        } else {
            int st_code = map_xfer_err_to_http(begin_rc);
            if (begin_rc == OPSLET_ERR_BAD_REQUEST && has_cl && content_len > 0u) {
                bool seg_overflow = (seg_size > 0u && content_len > (uint64_t) seg_size);
                bool exp_overflow = (has_expected_size &&
                                     (content_len > expected_size ||
                                      confirmed_offset > expected_size - content_len));
                bool max_overflow = (cfg != NULL && cfg->max_file_size > 0u &&
                                     (content_len > cfg->max_file_size ||
                                      confirmed_offset > cfg->max_file_size - content_len));
                if (seg_overflow || exp_overflow || max_overflow) {
                    st_code = 413;
                }
            }
            send_err_reply_close(c, st_code, rctx, false, begin_rc,
                                 err_msg[0] != '\0' ? err_msg : opslet_err_name(begin_rc));
        }
        return true;
    }

    st = (file_http_conn_t *) calloc(1, sizeof(*st));
    if (st == NULL) {
        file_xfer_http_upload_end_seg(upload_id, &put_h, false, offset_val);
        send_err_reply_close(c, 500, rctx, false, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        return true;
    }

    st->kind = FILE_HTTP_PUT;
    st->put_seg_active = true;
    opslet_snprintf(st->upload_id, sizeof(st->upload_id), "%s", upload_id);
    st->put_h = put_h;
    st->fp = st->put_h.fp;
    st->last_active_ms = pal_time_ms();
    st->has_req_ctx = true;
    st->req_ctx = s_put_req_ctx;
    memcpy(st->expected_sha256, sha_buf, 65u);
    st->seg_offset = offset_val;
    st->seg_size = seg_size;
    st->has_expected_total_size = has_expected_size;
    st->expected_total_size = expected_size;
    st->max_file_size = (cfg != NULL) ? cfg->max_file_size : 0u;
    st->is_chunked = is_chunked;
    st->content_length = content_len;
    opslet_http_chunk_init(&st->chunk_dec, false);
    opslet_sha256_init(&st->sha_ctx);
    if (st->req_ctx.encrypted) {
        uint8_t key[OPSLET_SEC_KEY_SIZE];
        uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE];
        if (cfg == NULL ||
            opslet_sec_http_derive_req_key(
                cfg->token, strlen(cfg->token),
                st->req_ctx.node_id, strlen(st->req_ctx.node_id),
                st->req_ctx.req_nonce, key, nonce) != 0) {
            free_http_conn(&st);
            send_err_reply_close(c, 500, rctx, false, OPSLET_ERR_INTERNAL_ERROR, "crypto init error");
            return true;
        }
        opslet_chacha20_init(&st->chacha, key, nonce, 0u);
        opslet_sec_wipe(key, sizeof(key));
        opslet_sec_wipe(nonce, sizeof(nonce));
        st->crypto_active = true;
    }

    *slot = st;

    if (send_100_continue && (is_chunked || content_len > 0u) && c->recv.len == 0u) {
        mg_printf(c, "HTTP/1.1 100 Continue\r\n\r\n");
    }

    process_put_recv(c, slot);
    return true;
}

/* =========================================================================
 * GET /v1/file (full <= limit or single-range 206 Partial Content)
 * ========================================================================= */

static bool parse_http_range(const struct mg_str *rng, uint64_t fsize,
                             uint64_t *out_start, uint64_t *out_end) {
    const char *p;
    size_t rem;
    const char *dash;

    if (rng == NULL || rng->len < 7u ||
        mg_strcasecmp(mg_str_n(rng->buf, 6u), mg_str("bytes=")) != 0) {
        return false;
    }
    p = rng->buf + 6;
    rem = rng->len - 6u;
    dash = (const char *) memchr(p, '-', rem);
    if (dash == NULL || fsize == 0u) {
        return false;
    }

    {
        size_t left_len = (size_t) (dash - p);
        size_t right_len = rem - left_len - 1u;
        uint64_t s = 0u;
        uint64_t e = fsize - 1u;

        if (left_len == 0u) {
            uint64_t suffix = 0u;
            if (!opslet_parse_u64_slice(dash + 1, right_len, &suffix) || suffix == 0u) {
                return false;
            }
            s = (suffix >= fsize) ? 0u : (fsize - suffix);
            e = fsize - 1u;
        } else {
            if (!opslet_parse_u64_slice(p, left_len, &s) || s >= fsize) {
                return false;
            }
            if (right_len > 0u) {
                if (!opslet_parse_u64_slice(dash + 1, right_len, &e)) {
                    return false;
                }
                if (e >= fsize) {
                    e = fsize - 1u;
                }
                if (e < s) {
                    return false;
                }
            }
        }
        *out_start = s;
        *out_end = e;
        return true;
    }
}

static void pump_get_send(struct mg_connection *c, file_http_conn_t **slot) {
    file_http_conn_t *st = *slot;

    if (st == NULL || st->kind != FILE_HTTP_GET) {
        return;
    }

    while (st->get_remaining > 0u && c->send.len < FILE_HTTP_SEND_HIGH_WATER) {
        size_t want = sizeof(s_io_buf);
        size_t space = FILE_HTTP_SEND_HIGH_WATER - c->send.len;
        size_t nread;

        if (want > space) {
            want = space;
        }
        if ((uint64_t) want > st->get_remaining) {
            want = (size_t) st->get_remaining;
        }
        nread = fread(s_io_buf, 1, want, st->fp);
        if (nread != want) {
            free_http_conn(slot);
            c->pfn = NULL;
            c->pfn_data = NULL;
            c->recv.len = 0u;
            c->is_closing = 1;
            return;
        }
        if (st->crypto_active &&
            opslet_chacha20_update(&st->chacha, s_io_buf, s_io_buf, nread) != 0) {
            free_http_conn(slot);
            c->pfn = NULL;
            c->pfn_data = NULL;
            c->recv.len = 0u;
            c->is_closing = 1;
            return;
        }
        if (!mg_send(c, s_io_buf, nread)) {
            free_http_conn(slot);
            c->pfn = NULL;
            c->pfn_data = NULL;
            c->recv.len = 0u;
            c->is_closing = 1;
            return;
        }
        st->get_remaining -= (uint64_t) nread;
        st->last_active_ms = pal_time_ms();
    }

    if (st->get_remaining == 0u) {
        free_http_conn(slot);
        http_ingress_drain_and_detach(c);
    }
}

static void send_get_headers_and_start(struct mg_connection *c, file_http_conn_t **slot,
                                       const char *content_sha256_hex) {
    file_http_conn_t *st = *slot;
    char cors[512];
    char sig_hdrs[512];
    int http_status = st->get_is_partial ? 206 : 200;
    const char *sha_use = (content_sha256_hex != NULL && content_sha256_hex[0] != '\0')
                              ? content_sha256_hex
                              : OPSLET_SEC_EMPTY_SHA256_HEX;

    http_server_build_cors_hdrs(cors, sizeof(cors), false);
    sig_hdrs[0] = '\0';
    if (!st->has_req_ctx ||
        dispatcher_sign_http_resp_ex(http_status, &st->req_ctx, NULL, 0u, sha_use,
                                     false, st->crypto_active ? st->get_resp_nonce : NULL,
                                     NULL, sig_hdrs, sizeof(sig_hdrs)) <= 0) {
        free_http_conn(slot);
        http_ingress_reply_close(c, 500, NULL, "internal error\n");
        return;
    }

    if (st->get_is_partial) {
        mg_printf(c,
                  "HTTP/1.1 206 Partial Content\r\n"
                  "%s"
                  "%s"
                  "X-File-Mtime: %llu\r\n"
                  "Content-Type: application/octet-stream\r\n"
                  "Accept-Ranges: bytes\r\n"
                  "Content-Range: bytes %llu-%llu/%llu\r\n"
                  "Content-Length: %llu\r\n"
                  "Connection: close\r\n\r\n",
                  cors,
                  sig_hdrs,
                  (unsigned long long) st->get_fmtime_ms,
                  (unsigned long long) st->get_rstart,
                  (unsigned long long) st->get_rend,
                  (unsigned long long) st->get_fsize,
                  (unsigned long long) st->get_send_len);
    } else {
        mg_printf(c,
                  "HTTP/1.1 200 OK\r\n"
                  "%s"
                  "%s"
                  "X-File-Mtime: %llu\r\n"
                  "Content-Type: application/octet-stream\r\n"
                  "Accept-Ranges: bytes\r\n"
                  "Content-Length: %llu\r\n"
                  "Connection: close\r\n\r\n",
                  cors,
                  sig_hdrs,
                  (unsigned long long) st->get_fmtime_ms,
                  (unsigned long long) st->get_send_len);
    }

    if (st->get_send_len == 0u) {
        free_http_conn(slot);
        http_ingress_drain_and_detach(c);
        return;
    }

    st->get_remaining = st->get_send_len;
    prehash_set_active(st, false);
    c->pfn_data = c;
    pump_get_send(c, slot);
}

static void pump_get_prehash(struct mg_connection *c, file_http_conn_t **slot) {
    file_http_conn_t *st = *slot;
    size_t budget = FILE_HTTP_PREHASH_STEP;

    if (st == NULL || st->kind != FILE_HTTP_GET || !st->get_prehashing) {
        return;
    }

    while (st->get_hash_remaining > 0u && budget > 0u) {
        size_t want = sizeof(s_io_buf);
        size_t nread;
        if (want > budget) {
            want = budget;
        }
        if ((uint64_t) want > st->get_hash_remaining) {
            want = (size_t) st->get_hash_remaining;
        }
        nread = fread(s_io_buf, 1, want, st->fp);
        if (nread != want) {
            const opslet_sec_http_req_ctx_t *rctx = st->has_req_ctx ? &st->req_ctx : NULL;
            c->pfn_data = NULL;
            send_err_reply_close(c, 500, rctx, false, OPSLET_ERR_INTERNAL_ERROR,
                                 "file read error during prehash");
            free_http_conn(slot);
            return;
        }
        if (st->crypto_active &&
            opslet_chacha20_update(&st->chacha, s_io_buf, s_io_buf, nread) != 0) {
            const opslet_sec_http_req_ctx_t *rctx = st->has_req_ctx ? &st->req_ctx : NULL;
            c->pfn_data = NULL;
            send_err_reply_close(c, 500, rctx, false, OPSLET_ERR_INTERNAL_ERROR,
                                 "crypto error during prehash");
            free_http_conn(slot);
            return;
        }
        opslet_sha256_update(&st->sha_ctx, s_io_buf, nread);
        st->get_hash_remaining -= (uint64_t) nread;
        budget -= nread;
        st->last_active_ms = pal_time_ms();
    }

    if (st->get_hash_remaining == 0u) {
        char hex[65];
        opslet_sha256_final_hex(&st->sha_ctx, hex);
        clearerr(st->fp);
        if (pal_file_seek(st->fp, st->get_rstart) != 0) {
            const opslet_sec_http_req_ctx_t *rctx = st->has_req_ctx ? &st->req_ctx : NULL;
            c->pfn_data = NULL;
            send_err_reply_close(c, 500, rctx, false, OPSLET_ERR_INTERNAL_ERROR, "seek failed");
            free_http_conn(slot);
            return;
        }
        if (st->crypto_active) {
            opslet_chacha20_init(&st->chacha, st->get_key, st->get_nonce, 0u);
        }
        send_get_headers_and_start(c, slot, hex);
    }
}

void file_http_start_get(struct mg_connection *c, struct mg_http_message *hm,
                         const opslet_sec_http_req_ctx_t *req_ctx,
                         file_http_conn_t **slot) {
    const opslet_config_t *cfg = dispatcher_config();
    char path_raw[1024];
    char final_path[1024];
    uint64_t fsize = 0u;
    uint64_t fmtime_ms = 0u;
    uint64_t rstart = 0u;
    uint64_t rend = 0u;
    uint64_t send_len = 0u;
    uint64_t max_single_get;
    bool is_partial = false;
    struct mg_str *rng;
    FILE *fp;
    file_http_conn_t *st;
    int prc;
    int qrc;
    size_t qlen = 0u;

    qrc = dispatcher_get_query_var(&hm->query, "path", path_raw, sizeof(path_raw), &qlen);
    if (qrc != 0 || qlen == 0u) {
        send_err_reply_close(c, 400, req_ctx, false, OPSLET_ERR_BAD_REQUEST,
                             qrc == -2 ? "invalid path query parameter"
                                       : "path query parameter is required");
        return;
    }

    prc = opslet_path_check_root(cfg, path_raw, false, final_path, sizeof(final_path));
    if (prc != OPSLET_ERR_OK) {
        int status = (prc == OPSLET_ERR_FORBIDDEN) ? 403 :
                     (prc == OPSLET_ERR_NOT_FOUND) ? 404 : 400;
        if (prc == OPSLET_ERR_FORBIDDEN) {
            OPSLET_LOGW("file", "get rejected: path escapes root_dir conn=%llu",
                        (unsigned long long) c->id);
        }
        send_err_reply_close(c, status, req_ctx, false, prc,
                             prc == OPSLET_ERR_FORBIDDEN ? "path escapes root_dir" : "file not found");
        return;
    }

    if (!file_xfer_http_slot_acquire()) {
        send_err_reply_close(c, 429, req_ctx, false, OPSLET_ERR_BUSY,
                             "max concurrent file transfers reached");
        return;
    }

    fp = file_xfer_open_read_reg(cfg, final_path, &fsize, NULL, &fmtime_ms);
    if (fp == NULL) {
        file_xfer_http_slot_release();
        if (errno == EISDIR || errno == EINVAL) {
            send_err_reply_close(c, 400, req_ctx, false, OPSLET_ERR_BAD_REQUEST,
                                 "path is not a regular file");
        } else if (errno == EACCES || errno == ELOOP) {
            send_err_reply_close(c, 403, req_ctx, false, OPSLET_ERR_FORBIDDEN,
                                 "permission denied");
        } else if (errno == ENOENT || errno == ENOTDIR) {
            send_err_reply_close(c, 404, req_ctx, false, OPSLET_ERR_NOT_FOUND,
                                 "file not found");
        } else {
            send_err_reply_close(c, 500, req_ctx, false, OPSLET_ERR_INTERNAL_ERROR,
                                 "failed to open file");
        }
        return;
    }

    rng = mg_http_get_header(hm, "Range");
    if (rng != NULL) {
        if (!parse_http_range(rng, fsize, &rstart, &rend)) {
            char cors[512];
            char sig_hdrs[512];
            char hdrs[1200];
            fclose(fp);
            file_xfer_http_slot_release();
            http_server_build_cors_hdrs(cors, sizeof(cors), false);
            sig_hdrs[0] = '\0';
            if (req_ctx != NULL) {
                if (dispatcher_sign_http_resp(416, req_ctx, NULL, 0u,
                                              OPSLET_SEC_EMPTY_SHA256_HEX, false,
                                              sig_hdrs, sizeof(sig_hdrs)) <= 0) {
                    http_ingress_reply_close(c, 500, NULL, "internal error\n");
                    return;
                }
            }
            opslet_snprintf(hdrs, sizeof(hdrs),
                     "%s%sX-File-Mtime: %llu\r\nContent-Range: bytes */%llu\r\n",
                     cors, sig_hdrs,
                     (unsigned long long) fmtime_ms,
                     (unsigned long long) fsize);
            http_ingress_reply_close(c, 416, hdrs, "");
            return;
        }
        is_partial = true;
        send_len = (rend - rstart) + 1ULL;
    } else {
        rstart = 0u;
        rend = (fsize > 0u) ? (fsize - 1ULL) : 0u;
        send_len = fsize;
    }

    max_single_get = FILE_HTTP_PREHASH_MAX;
    if (send_len > max_single_get) {
        OPSLET_LOGW("file", "get rejected: exceeds single GET limit conn=%llu size=%llu limit=%llu",
                    (unsigned long long) c->id, (unsigned long long) send_len,
                    (unsigned long long) max_single_get);
        fclose(fp);
        file_xfer_http_slot_release();
        send_err_reply_close(c, 413, req_ctx, false, OPSLET_ERR_BAD_REQUEST,
                             "GET exceeds 64 MiB limit; use Range requests");
        return;
    }

    if (rstart > 0u && pal_file_seek(fp, rstart) != 0) {
        fclose(fp);
        file_xfer_http_slot_release();
        send_err_reply_close(c, 500, req_ctx, false, OPSLET_ERR_INTERNAL_ERROR, "seek failed");
        return;
    }

    st = (file_http_conn_t *) calloc(1, sizeof(*st));
    if (st == NULL) {
        fclose(fp);
        file_xfer_http_slot_release();
        send_err_reply_close(c, 500, req_ctx, false, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        return;
    }

    st->kind = FILE_HTTP_GET;
    st->fp = fp;
    st->last_active_ms = pal_time_ms();
    if (req_ctx != NULL) {
        st->has_req_ctx = true;
        st->req_ctx = *req_ctx;
    }
    st->get_is_partial = is_partial;
    st->get_rstart = rstart;
    st->get_rend = rend;
    st->get_fsize = fsize;
    st->get_fmtime_ms = fmtime_ms;
    st->get_send_len = send_len;
    *slot = st;

    /* Detach HTTP parser immediately so pipelined requests after GET /v1/file
     * cannot execute; keep is_draining=0 until response transfer completes. */
    c->pfn = NULL;
    c->recv.len = 0u;

    OPSLET_LOGI("file", "get started proto=http conn=%llu size=%llu partial=%d",
                (unsigned long long) c->id, (unsigned long long) send_len,
                is_partial ? 1 : 0);

    if (send_len == 0u) {
        send_get_headers_and_start(c, slot, OPSLET_SEC_EMPTY_SHA256_HEX);
        return;
    }

    if (st->has_req_ctx && st->req_ctx.encrypted) {
        if (cfg == NULL ||
            opslet_sec_gen_nonce_hex(st->get_resp_nonce) != 0 ||
            opslet_sec_http_derive_resp_key(
                cfg->token, strlen(cfg->token),
                st->req_ctx.node_id, strlen(st->req_ctx.node_id),
                st->req_ctx.req_nonce, st->get_resp_nonce,
                st->get_key, st->get_nonce) != 0) {
            free_http_conn(slot);
            send_err_reply_close(c, 500, req_ctx, false, OPSLET_ERR_INTERNAL_ERROR, "crypto init error");
            return;
        }
        opslet_chacha20_init(&st->chacha, st->get_key, st->get_nonce, 0u);
        st->crypto_active = true;
    }

    prehash_set_active(st, true);
    st->get_hash_remaining = send_len;
    opslet_sha256_init(&st->sha_ctx);
    c->pfn_data = c;
    pump_get_prehash(c, slot);
}

void file_http_handle_event(struct mg_connection *c, int ev, file_http_conn_t **slot) {
    file_http_conn_t *st;
    if (slot == NULL || *slot == NULL) {
        return;
    }
    st = *slot;

    if (ev == MG_EV_READ && st->kind == FILE_HTTP_PUT) {
        process_put_recv(c, slot);
    } else if (ev == MG_EV_WRITE && st->kind == FILE_HTTP_GET && !st->get_prehashing) {
        pump_get_send(c, slot);
    } else if (ev == MG_EV_POLL) {
        if (st->kind == FILE_HTTP_GET) {
            if (st->get_prehashing) {
                pump_get_prehash(c, slot);
            } else {
                pump_get_send(c, slot);
            }
            st = *slot;
            if (st == NULL) {
                return;
            }
        }
        {
            uint64_t now_ms = pal_time_ms();
            if (now_ms >= st->last_active_ms && (now_ms - st->last_active_ms) > FILE_HTTP_IDLE_MS) {
                free_http_conn(slot);
                c->pfn = NULL;
                c->pfn_data = NULL;
                c->recv.len = 0u;
                c->is_closing = 1;
            }
        }
    } else if (ev == MG_EV_ERROR || ev == MG_EV_CLOSE) {
        free_http_conn(slot);
    }
}

void file_http_cleanup_conn(file_http_conn_t **slot) {
    free_http_conn(slot);
}

void file_http_reset(void) {
    g_prehash_active = 0u;
    opslet_sec_wipe(s_io_buf, sizeof(s_io_buf));
    opslet_sec_wipe(&s_put_req_ctx, sizeof(s_put_req_ctx));
}
