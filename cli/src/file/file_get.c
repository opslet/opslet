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
#include "opslet/dns.h"
#include "opslet/hash.h"
#include "opslet/http_chunk.h"
#include "opslet/log.h"
#include "opslet/pal.h"
#include "opslet/sec.h"
#include "opslet/util.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CLI_HTTP_RANGE_CHUNK_BYTES  (16ULL * 1024ULL * 1024ULL)
#define CLI_HTTP_RANGE_MAX_RETRIES  3
#define CLI_STREAM_SEG_BYTES        (4u * 1024u * 1024u)
#define CLI_STREAM_WINDOW_REQ       16u
#define CLI_MQTT_GET_EARLY_FRAME_MAX 64u
#define CLI_MQTT_GET_EARLY_BYTES_MAX (2u * 1024u * 1024u)
#define CLI_STREAM_ACK_DELAY_MS     200ULL
#define CLI_STREAM_MAX_CONSEC_FAIL  10
#define CLI_SEG_HASH_PEND_CAP       4u
#define CLI_SIDECAR_READ_CAP        8192u

/* =========================================================================
 * Temp file & sidecar resume helpers
 * ========================================================================= */

static bool split_local_path(const char *local_path, size_t *dir_len_out,
                             const char **base_out) {
    const char *slash;
    const char *base;
    size_t dir_len = 0u;

    if (local_path == NULL || local_path[0] == '\0') {
        return false;
    }
    slash = strrchr(local_path, '/');
#ifdef _WIN32
    {
        const char *bslash = strrchr(local_path, '\\');
        if (bslash != NULL && (slash == NULL || bslash > slash)) {
            slash = bslash;
        }
    }
#endif
    if (slash != NULL) {
        dir_len = (size_t) (slash - local_path) + 1u;
        base = slash + 1;
#ifdef _WIN32
    } else if (isalpha((unsigned char) local_path[0]) && local_path[1] == ':') {
        dir_len = 2u;
        base = local_path + 2;
#endif
    } else {
        base = local_path;
    }
    if (base[0] == '\0' || strcmp(base, ".") == 0 || strcmp(base, "..") == 0) {
        return false;
    }
    if (dir_len_out != NULL) {
        *dir_len_out = dir_len;
    }
    if (base_out != NULL) {
        *base_out = base;
    }
    return true;
}

static bool is_valid_get_tmp_name(const char *local_base, const char *tmp_name) {
    size_t base_len;
    const char *p;
    size_t digits = 0u;
    size_t hex = 0u;

    if (local_base == NULL || local_base[0] == '\0' ||
        tmp_name == NULL || tmp_name[0] != '.') {
        return false;
    }
    if (strchr(tmp_name, '/') != NULL) {
        return false;
    }
#ifdef _WIN32
    if (strchr(tmp_name, '\\') != NULL || strchr(tmp_name, ':') != NULL) {
        return false;
    }
#endif
    base_len = strlen(local_base);
    p = tmp_name + 1;
    if (strncmp(p, local_base, base_len) != 0) {
        return false;
    }
    p += base_len;
    if (strncmp(p, ".opsctl.", 8u) != 0) {
        return false;
    }
    p += 8u;
    while (*p >= '0' && *p <= '9') {
        digits++;
        p++;
    }
    if (digits == 0u || digits > 20u || *p != '.') {
        return false;
    }
    p++;
    while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f')) {
        hex++;
        p++;
    }
    if (hex != 12u) {
        return false;
    }
    return strcmp(p, ".tmp") == 0;
}

static bool make_get_sidecar_path(const char *local_path, char *out, size_t cap) {
    const char *base = NULL;
    size_t dir_len = 0u;
    int n;

    if (out == NULL || cap == 0u || !split_local_path(local_path, &dir_len, &base) ||
        dir_len >= cap) {
        return false;
    }
    if (dir_len > 0u) {
        n = opslet_snprintf(out, cap, "%.*s.%s.opslet.resume.json", (int) dir_len, local_path, base);
    } else {
        n = opslet_snprintf(out, cap, ".%s.opslet.resume.json", base);
    }
    return n > 0 && (size_t) n < cap;
}

typedef struct {
    char     tmp_path[1280];
    uint64_t size;
    uint64_t mtime_ms;
    uint64_t offset;
    bool     has_mtime;
} get_sidecar_t;

static bool load_get_sidecar(const char *sidecar_path, const char *local_path,
                             const char *remote_path, get_sidecar_t *out) {
    FILE *fp;
    char *buf;
    size_t n;
    int extra;
    char sc_remote[1024];
    char raw_tmp[sizeof(out->tmp_path)];
    size_t dir_len = 0u;
    const char *local_base = NULL;
    const char *tmp_name = NULL;
    int plen;

    memset(out, 0, sizeof(*out));
    if (sidecar_path == NULL || remote_path == NULL ||
        !split_local_path(local_path, &dir_len, &local_base) ||
        dir_len >= sizeof(out->tmp_path)) {
        return false;
    }
    fp = pal_file_open_read_reg(sidecar_path, true, NULL, NULL);
    if (fp == NULL) {
        return false;
    }
    buf = (char *) malloc(CLI_SIDECAR_READ_CAP);
    if (buf == NULL) {
        fclose(fp);
        return false;
    }
    n = fread(buf, 1, CLI_SIDECAR_READ_CAP - 1u, fp);
    extra = fgetc(fp);
    fclose(fp);
    if (n == 0u || extra != EOF) {
        free(buf);
        return false;
    }
    buf[n] = '\0';

    sc_remote[0] = '\0';
    raw_tmp[0] = '\0';
    if (opslet_json_get_str(buf, n, "remote_path", sc_remote, sizeof(sc_remote)) != OPSLET_OK ||
        opslet_json_get_u64(buf, n, "size", &out->size) != OPSLET_OK ||
        opslet_json_get_u64(buf, n, "offset", &out->offset) != OPSLET_OK) {
        free(buf);
        return false;
    }
    if (opslet_json_get_str(buf, n, "tmp_name", raw_tmp, sizeof(raw_tmp)) == OPSLET_OK) {
        tmp_name = raw_tmp;
    } else if (opslet_json_get_str(buf, n, "tmp_path", raw_tmp, sizeof(raw_tmp)) == OPSLET_OK) {
        if (dir_len > 0u) {
            if (strlen(raw_tmp) <= dir_len || memcmp(raw_tmp, local_path, dir_len) != 0) {
                free(buf);
                return false;
            }
            tmp_name = raw_tmp + dir_len;
        } else {
            tmp_name = raw_tmp;
        }
    } else {
        free(buf);
        return false;
    }
    if (opslet_json_get_u64(buf, n, "mtime_ms", &out->mtime_ms) == OPSLET_OK) {
        out->has_mtime = true;
    }
    free(buf);
    if (!is_valid_get_tmp_name(local_base, tmp_name) ||
        strcmp(sc_remote, remote_path) != 0 ||
        out->offset == 0u || out->offset >= out->size) {
        return false;
    }
    if (dir_len > 0u) {
        plen = opslet_snprintf(out->tmp_path, sizeof(out->tmp_path), "%.*s%s",
                        (int) dir_len, local_path, tmp_name);
    } else {
        plen = opslet_snprintf(out->tmp_path, sizeof(out->tmp_path), "%s", tmp_name);
    }
    if (plen <= 0 || (size_t) plen >= sizeof(out->tmp_path)) {
        out->tmp_path[0] = '\0';
        return false;
    }
    return true;
}

static void save_get_sidecar(const char *sidecar_path, const char *remote_path,
                             const char *tmp_path, uint64_t size,
                             bool has_mtime, uint64_t mtime_ms, uint64_t offset) {
    opslet_jbuf_t jb;
    char *json;
    size_t jlen = 0u;
    const char *tmp_name = NULL;
    char tmp_sc[1408];
    uint8_t rnd[4] = {0};
    char rhex[9];
    char tag[32];
    FILE *fp;

    if (sidecar_path == NULL || sidecar_path[0] == '\0' ||
        offset == 0u || offset >= size ||
        !split_local_path(tmp_path, NULL, &tmp_name)) {
        return;
    }
    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"remote_path\":");
    (void) opslet_jbuf_append_json_cstr(&jb, remote_path);
    (void) opslet_jbuf_append_cstr(&jb, ",\"tmp_name\":");
    (void) opslet_jbuf_append_json_cstr(&jb, tmp_name);
    (void) opslet_jbuf_append_cstr(&jb, ",\"size\":");
    (void) opslet_jbuf_append_u64(&jb, size);
    if (has_mtime) {
        (void) opslet_jbuf_append_cstr(&jb, ",\"mtime_ms\":");
        (void) opslet_jbuf_append_u64(&jb, mtime_ms);
    }
    (void) opslet_jbuf_append_cstr(&jb, ",\"offset\":");
    (void) opslet_jbuf_append_u64(&jb, offset);
    (void) opslet_jbuf_append_char(&jb, '}');
    json = opslet_jbuf_detach(&jb, &jlen);
    if (json == NULL) {
        return;
    }
    if (pal_random_bytes(rnd, sizeof(rnd)) != 0) {
        uint32_t fb = (uint32_t) pal_time_ms() ^ (uint32_t) pal_getpid();
        memcpy(rnd, &fb, sizeof(rnd));
    }
    opslet_sec_hex_encode(rnd, sizeof(rnd), rhex);
    opslet_snprintf(tag, sizeof(tag), "%lu.%s", pal_getpid(), rhex);
    if (opslet_path_make_sibling_tmp(sidecar_path, "sc", tag, tmp_sc, sizeof(tmp_sc)) == 0) {
        fp = pal_file_open_excl(tmp_sc);
        if (fp != NULL) {
            bool ok = (fwrite(json, 1, jlen, fp) == jlen && fflush(fp) == 0);
            if (fclose(fp) != 0) {
                ok = false;
            }
            if (!ok || pal_file_atomic_rename(tmp_sc, sidecar_path) != 0) {
                (void) pal_file_remove(tmp_sc);
            }
        }
    }
    free(json);
}

static FILE *open_local_tmp_file(const char *final_path, char *tmp_out, size_t tmp_cap,
                                 cli_err_t *err) {
    unsigned long pid = pal_getpid();
    int attempt;

    if (tmp_out != NULL && tmp_cap > 0u) {
        tmp_out[0] = '\0';
    }
    if (final_path == NULL || final_path[0] == '\0' || tmp_out == NULL || tmp_cap == 0u) {
        set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "invalid local output path");
        return NULL;
    }

    for (attempt = 0; attempt < 16; attempt++) {
        uint8_t rnd[6] = {0};
        char rhex[13];
        char tag[48];
        int prc;
        FILE *fp;

        if (pal_random_bytes(rnd, sizeof(rnd)) != 0) {
            uint64_t fb = pal_time_ms() ^ ((uint64_t) pid << 16) ^ (uint64_t) attempt;
            memcpy(rnd, &fb, sizeof(rnd));
        }
        opslet_sec_hex_encode(rnd, sizeof(rnd), rhex);
        opslet_snprintf(tag, sizeof(tag), "%lu.%s", pid, rhex);

        prc = opslet_path_make_sibling_tmp(final_path, "opsctl", tag, tmp_out, tmp_cap);
        if (prc == -1) {
            set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "local output path must name a file");
            return NULL;
        }
        if (prc != 0) {
            set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "local output path too long");
            return NULL;
        }

        fp = pal_file_open_excl(tmp_out);
        if (fp != NULL) {
            return fp;
        }
        if (errno != EEXIST) {
            char msg[256];
            opslet_snprintf(msg, sizeof(msg), "cannot create temp file '%s': %s", tmp_out, strerror(errno));
            tmp_out[0] = '\0';
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, msg);
            return NULL;
        }
    }

    tmp_out[0] = '\0';
    set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "could not allocate unique temp file");
    return NULL;
}

/* =========================================================================
 * File GET: Direct HTTP (single GET <= limit or ranged 206 with X-File-Mtime)
 * ========================================================================= */

typedef struct {
    cli_client_t               *cli;
    const char                 *url;
    const char                 *local_path;
    char                        tmp_path[1280];
    char                        req_nonce[33];
    FILE                       *fp;
    bool                        keep_fp_open;
    opslet_sha256_t             sha_ctx;
    char                        expected_sha256[65];
    bool                        crypto_active;
    opslet_chacha20_ctx_t       chacha;
    bool                        is_range_req;
    uint64_t                    req_range_start;
    uint64_t                    req_range_end;
    bool                        has_content_range;
    uint64_t                    resp_range_start;
    uint64_t                    resp_range_end;
    uint64_t                    resp_total_size;
    bool                        has_resp_mtime;
    uint64_t                    resp_mtime_ms;
    bool                        streaming;
    bool                        use_length;
    bool                        is_chunked;
    opslet_http_chunk_decoder_t chunk_dec;
    uint64_t                    content_length;
    uint64_t                    bytes_received;
    uint64_t                    progress_base;
    uint64_t                    progress_total;
    bool                        body_complete;
    bool                        write_err;
    bool                        has_net_err;
    bool                        resp_sig_ok;
    bool                        clock_calibrated;

    bool                        show_progress;
    uint64_t                    start_ms;
    uint64_t                    last_prog_ms;
    uint64_t                    last_active_ms;

    bool                        done;
    bool                        conn_closed;
    int                         http_status;
    char                       *err_body;
    size_t                      err_len;
    char                        net_err[256];
} http_get_ctx_t;

static bool parse_content_range_hdr(const struct mg_str *hdr, uint64_t *start_out,
                                    uint64_t *end_out, uint64_t *total_out) {
    const char *p;
    size_t rem;
    const char *dash;
    const char *slash;
    uint64_t rs = 0u;
    uint64_t re = 0u;
    uint64_t rt = 0u;

    if (hdr == NULL || hdr->buf == NULL || hdr->len < 10u) {
        return false;
    }
    p = hdr->buf;
    rem = hdr->len;
    while (rem > 0u && (*p == ' ' || *p == '\t')) {
        p++;
        rem--;
    }
    if (rem < 6u || mg_strcasecmp(mg_str_n(p, 6u), mg_str("bytes ")) != 0) {
        return false;
    }
    p += 6u;
    rem -= 6u;
    while (rem > 0u && (*p == ' ' || *p == '\t')) {
        p++;
        rem--;
    }
    dash = (const char *) memchr(p, '-', rem);
    if (dash == NULL || dash == p) {
        return false;
    }
    slash = (const char *) memchr(dash + 1, '/', rem - (size_t) (dash + 1 - p));
    if (slash == NULL || slash == dash + 1) {
        return false;
    }
    if (!opslet_parse_u64_slice(p, (size_t) (dash - p), &rs) ||
        !opslet_parse_u64_slice(dash + 1, (size_t) (slash - (dash + 1)), &re) ||
        !opslet_parse_u64_slice(slash + 1, rem - (size_t) (slash + 1 - p), &rt)) {
        return false;
    }
    if (rs > re || re >= rt) {
        return false;
    }
    *start_out = rs;
    *end_out = re;
    *total_out = rt;
    return true;
}

static uint8_t s_get_dec_buf[16384];

static void http_get_write_bytes(http_get_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (len == 0u || ctx->write_err) {
        return;
    }
    opslet_sha256_update(&ctx->sha_ctx, data, len);
    if (!ctx->crypto_active) {
        if (fwrite(data, 1, len, ctx->fp) != len) {
            ctx->write_err = true;
            opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s", "disk write error");
            return;
        }
    } else {
        size_t off = 0u;
        size_t max_used = 0u;
        while (off < len) {
            size_t chunk = len - off;
            if (chunk > sizeof(s_get_dec_buf)) {
                chunk = sizeof(s_get_dec_buf);
            }
            if (chunk > max_used) {
                max_used = chunk;
            }
            if (opslet_chacha20_update(&ctx->chacha, data + off, s_get_dec_buf, chunk) != 0) {
                opslet_sec_wipe(s_get_dec_buf, max_used);
                ctx->write_err = true;
                opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s", "download decryption error");
                return;
            }
            if (fwrite(s_get_dec_buf, 1, chunk, ctx->fp) != chunk) {
                opslet_sec_wipe(s_get_dec_buf, max_used);
                ctx->write_err = true;
                opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s", "disk write error");
                return;
            }
            off += chunk;
        }
        opslet_sec_wipe(s_get_dec_buf, max_used);
    }
    ctx->bytes_received += (uint64_t) len;
    ctx->last_active_ms = pal_time_ms();
    if (ctx->show_progress && (ctx->last_active_ms - ctx->last_prog_ms >= 100ULL)) {
        uint64_t total_hint = (ctx->progress_total > 0u)
                                  ? ctx->progress_total
                                  : (ctx->use_length ? ctx->content_length : 0u);
        print_progress("Downloading:", ctx->progress_base + ctx->bytes_received,
                       total_hint, ctx->start_ms, false);
        ctx->last_prog_ms = ctx->last_active_ms;
    }
}

static int http_get_chunk_cb(void *cb_ctx, const uint8_t *data, size_t len) {
    http_get_ctx_t *ctx = (http_get_ctx_t *) cb_ctx;
    http_get_write_bytes(ctx, data, len);
    return ctx->write_err ? -1 : 0;
}

static void http_get_consume_chunked(struct mg_connection *c, http_get_ctx_t *ctx) {
    size_t consumed = 0u;
    const char *err_msg = NULL;
    opslet_http_chunk_rc_t rc;

    if (ctx->write_err) {
        c->recv.len = 0u;
        ctx->done = true;
        c->is_closing = 1;
        return;
    }

    rc = opslet_http_chunk_feed(&ctx->chunk_dec, c->recv.buf, c->recv.len,
                                &consumed, http_get_chunk_cb, ctx, &err_msg);
    if (consumed > 0u) {
        mg_iobuf_del(&c->recv, 0, consumed);
    }
    if (rc == OPSLET_CHUNK_ERR_PROTO) {
        ctx->write_err = true;
        opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s",
                 err_msg != NULL ? err_msg : "malformed chunk");
        c->recv.len = 0u;
        ctx->done = true;
        c->is_closing = 1;
        return;
    }
    if (rc == OPSLET_CHUNK_ERR_CB || ctx->write_err) {
        c->recv.len = 0u;
        ctx->done = true;
        c->is_closing = 1;
        return;
    }
    if (rc == OPSLET_CHUNK_DONE_RC) {
        c->recv.len = 0u;
        ctx->body_complete = true;
        ctx->done = true;
        c->is_closing = 1;
    }
}

static void http_get_consume(struct mg_connection *c, http_get_ctx_t *ctx) {
    if (ctx->is_chunked) {
        http_get_consume_chunked(c, ctx);
        return;
    }
    if (c->recv.len > 0u) {
        size_t take = c->recv.len;
        if (ctx->use_length) {
            uint64_t rem = (ctx->bytes_received < ctx->content_length)
                               ? (ctx->content_length - ctx->bytes_received)
                               : 0u;
            if ((uint64_t) take > rem) {
                take = (size_t) rem;
            }
        }
        if (take > 0u) {
            http_get_write_bytes(ctx, c->recv.buf, take);
            mg_iobuf_del(&c->recv, 0, take);
        }
    }
    if (ctx->write_err) {
        c->recv.len = 0u;
        ctx->done = true;
        c->is_closing = 1;
        return;
    }
    if (ctx->use_length && ctx->bytes_received >= ctx->content_length) {
        c->recv.len = 0u;
        ctx->body_complete = true;
        ctx->done = true;
        c->is_closing = 1;
    }
}

static void http_get_ev_handler(struct mg_connection *c, int ev, void *ev_data) {
    http_get_ctx_t *ctx = (http_get_ctx_t *) c->fn_data;
    if (ctx == NULL) {
        return;
    }

    if (ev == MG_EV_CONNECT) {
        char host_hdr[300];
        char auth_hdrs[512];
        struct mg_str host = (opslet_url_host_header(ctx->url, host_hdr, sizeof(host_hdr)) == 0)
                                 ? mg_str(host_hdr)
                                 : mg_url_host(ctx->url);
        const char *uri = mg_url_uri(ctx->url);
        ctx->last_active_ms = pal_time_ms();
        if (mg_url_is_ssl(ctx->url)) {
            cli_tls_init_conn(ctx->cli, c, ctx->url);
            if (c->is_closing) {
                return;
            }
        }
        if (!cli_http_build_auth_headers(ctx->cli, "GET", ctx->url,
                                         OPSLET_SEC_EMPTY_SHA256_HEX, NULL, ctx->req_nonce,
                                         auth_hdrs, sizeof(auth_hdrs))) {
            opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s", "failed to sign HTTP GET request");
            ctx->done = true;
            c->is_closing = 1;
            return;
        }
        {
            char range_hdr[96];
            if (ctx->is_range_req) {
                opslet_snprintf(range_hdr, sizeof(range_hdr), "Range: bytes=%llu-%llu\r\n",
                         (unsigned long long) ctx->req_range_start,
                         (unsigned long long) ctx->req_range_end);
            } else {
                range_hdr[0] = '\0';
            }
            mg_printf(c,
                      "GET %s HTTP/1.1\r\n"
                      "Host: %.*s\r\n"
                      "%s"
                      "%s"
                      "Connection: close\r\n\r\n",
                      uri, (int) host.len, host.buf, range_hdr, auth_hdrs);
        }
    } else if (ev == MG_EV_HTTP_HDRS) {
        struct mg_http_message *hm = (struct mg_http_message *) ev_data;
        int status = mg_http_status(hm);
        int expected_status = ctx->is_range_req ? 206 : 200;
        struct mg_str *mtime_h;
        size_t head_len = hm->head.len;
        size_t hi;
        size_t cl_count = 0u;
        size_t te_count = 0u;
        struct mg_str cl_val = {NULL, 0u};
        struct mg_str te_val = {NULL, 0u};
        char signed_sha[65];
        char resp_nonce[33];

        ctx->http_status = status;
        ctx->last_active_ms = pal_time_ms();

        if (status != expected_status) {
            return;
        }

        if (!cli_http_verify_resp(ctx->cli, hm, "GET", ctx->url,
                                  ctx->req_nonce, false, signed_sha, resp_nonce, NULL)) {
            ctx->resp_sig_ok = false;
            opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s",
                     "invalid HTTP GET response signature");
            mg_iobuf_del(&c->recv, 0, head_len);
            c->is_closing = 1;
            ctx->done = true;
            return;
        }
        ctx->resp_sig_ok = true;
        memcpy(ctx->expected_sha256, signed_sha, 65u);
        if (ctx->cli->encrypt) {
            uint8_t key[OPSLET_SEC_KEY_SIZE];
            uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE];
            if (opslet_sec_http_derive_resp_key(
                    ctx->cli->token, strlen(ctx->cli->token), "", 0u,
                    ctx->req_nonce, resp_nonce, key, nonce) != 0) {
                ctx->write_err = true;
                opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s",
                         "failed to derive download decryption key");
                mg_iobuf_del(&c->recv, 0, head_len);
                c->is_closing = 1;
                ctx->done = true;
                return;
            }
            opslet_chacha20_init(&ctx->chacha, key, nonce, 0u);
            opslet_sec_wipe(key, sizeof(key));
            opslet_sec_wipe(nonce, sizeof(nonce));
            ctx->crypto_active = true;
        }

        mtime_h = mg_http_get_header(hm, "X-File-Mtime");
        if (mtime_h != NULL && mtime_h->len > 0u) {
            uint64_t mv = 0u;
            if (opslet_parse_u64_slice(mtime_h->buf, mtime_h->len, &mv)) {
                ctx->has_resp_mtime = true;
                ctx->resp_mtime_ms = mv;
            }
        }

        for (hi = 0u; hi < MG_MAX_HTTP_HEADERS; hi++) {
            if (hm->headers[hi].name.len == 0u) {
                break;
            }
            if (mg_strcasecmp(hm->headers[hi].name, mg_str("Content-Length")) == 0) {
                cl_count++;
                cl_val = hm->headers[hi].value;
            } else if (mg_strcasecmp(hm->headers[hi].name, mg_str("Transfer-Encoding")) == 0) {
                te_count++;
                te_val = hm->headers[hi].value;
            }
        }
        if (hi == MG_MAX_HTTP_HEADERS || cl_count > 1u || te_count > 1u ||
            (cl_count > 0u && te_count > 0u)) {
            ctx->write_err = true;
            opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s",
                     "invalid HTTP GET response framing headers");
            mg_iobuf_del(&c->recv, 0, head_len);
            c->is_closing = 1;
            ctx->done = true;
            return;
        }
        if (te_count == 1u) {
            if (mg_strcasecmp(te_val, mg_str("chunked")) != 0) {
                ctx->write_err = true;
                opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s",
                         "unsupported Transfer-Encoding in HTTP GET response");
                mg_iobuf_del(&c->recv, 0, head_len);
                c->is_closing = 1;
                ctx->done = true;
                return;
            }
            ctx->is_chunked = true;
            opslet_http_chunk_init(&ctx->chunk_dec, true);
        } else if (cl_count == 1u) {
            if (!opslet_parse_u64_slice(cl_val.buf, cl_val.len, &ctx->content_length)) {
                ctx->write_err = true;
                opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s",
                         "invalid Content-Length in HTTP GET response");
                mg_iobuf_del(&c->recv, 0, head_len);
                c->is_closing = 1;
                ctx->done = true;
                return;
            }
            ctx->use_length = true;
        }
        if (ctx->is_range_req) {
            struct mg_str *cr_h = mg_http_get_header(hm, "Content-Range");
            uint64_t rs = 0u, re = 0u, rt = 0u;
            uint64_t expected_chunk_len;
            if (!parse_content_range_hdr(cr_h, &rs, &re, &rt) ||
                rs != ctx->req_range_start || re > ctx->req_range_end) {
                ctx->write_err = true;
                opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s",
                         "invalid Content-Range in HTTP 206 response");
                mg_iobuf_del(&c->recv, 0, head_len);
                c->is_closing = 1;
                ctx->done = true;
                return;
            }
            expected_chunk_len = (re - rs) + 1ULL;
            if (!ctx->use_length || ctx->content_length != expected_chunk_len) {
                ctx->write_err = true;
                opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s",
                         "Content-Length mismatch with Content-Range in HTTP 206 response");
                mg_iobuf_del(&c->recv, 0, head_len);
                c->is_closing = 1;
                ctx->done = true;
                return;
            }
            ctx->has_content_range = true;
            ctx->resp_range_start = rs;
            ctx->resp_range_end = re;
            ctx->resp_total_size = rt;
        }

        if (!ctx->keep_fp_open) {
            cli_err_t open_err;
            memset(&open_err, 0, sizeof(open_err));
            ctx->fp = open_local_tmp_file(ctx->local_path, ctx->tmp_path, sizeof(ctx->tmp_path),
                                          &open_err);
            if (ctx->fp == NULL) {
                opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s", open_err.msg);
                ctx->write_err = true;
                mg_iobuf_del(&c->recv, 0, head_len);
                c->is_closing = 1;
                ctx->done = true;
                return;
            }
        } else if (ctx->fp == NULL) {
            opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s", "local output file not open");
            ctx->write_err = true;
            mg_iobuf_del(&c->recv, 0, head_len);
            c->is_closing = 1;
            ctx->done = true;
            return;
        }
        opslet_sha256_init(&ctx->sha_ctx);
        ctx->streaming = true;

        mg_iobuf_del(&c->recv, 0, head_len);
        http_get_consume(c, ctx);
    } else if (ev == MG_EV_READ) {
        if (ctx->streaming && !ctx->done) {
            http_get_consume(c, ctx);
        }
    } else if (ev == MG_EV_HTTP_MSG) {
        if (!ctx->streaming && !ctx->done) {
            struct mg_http_message *hm = (struct mg_http_message *) ev_data;
            char resp_nonce[33];
            free(ctx->err_body);
            ctx->err_body = NULL;
            ctx->err_len = 0u;
            ctx->http_status = mg_http_status(hm);
            ctx->resp_sig_ok = cli_http_verify_resp(ctx->cli, hm, "GET", ctx->url,
                                                    ctx->req_nonce, true, NULL, resp_nonce,
                                                    &ctx->clock_calibrated);
            if (ctx->resp_sig_ok && ctx->cli->encrypt) {
                if (cli_http_decrypt_resp_body(ctx->cli, ctx->req_nonce, resp_nonce,
                                               hm->body.buf, hm->body.len, &ctx->err_body)) {
                    ctx->err_len = hm->body.len;
                } else {
                    ctx->resp_sig_ok = false;
                }
            } else {
                ctx->err_body = (char *) malloc(hm->body.len + 1u);
                if (ctx->err_body != NULL) {
                    if (hm->body.len > 0u) {
                        memcpy(ctx->err_body, hm->body.buf, hm->body.len);
                    }
                    ctx->err_body[hm->body.len] = '\0';
                    ctx->err_len = hm->body.len;
                }
            }
            ctx->done = true;
            c->is_closing = 1;
        }
    } else if (ev == MG_EV_ERROR) {
        ctx->has_net_err = true;
        if (ev_data != NULL) {
            opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s", (const char *) ev_data);
        }
    } else if (ev == MG_EV_CLOSE) {
        if (ctx->streaming && !ctx->use_length && !ctx->is_chunked &&
            !ctx->write_err && !ctx->has_net_err) {
            ctx->body_complete = true;
        }
        opslet_chacha20_wipe(&ctx->chacha);
        ctx->crypto_active = false;
        ctx->conn_closed = true;
        ctx->done = true;
        c->fn_data = NULL;
    }
}

static bool http_get_status_invalidates_checkpoint(int status) {
    return status == 400 || status == 404 || status == 409 || status == 416;
}

static int file_get_http_ranged(cli_client_t *cli, const char *url, const char *connect_url,
                                const char *remote_path, const char *local_path,
                                bool resume, bool show_progress,
                                cli_file_result_t *out_res, cli_err_t *err) {
    char sidecar_path[1280];
    bool has_sidecar = false;
    char tmp_path[1280];
    FILE *fp = NULL;
    uint64_t idle_limit_ms = (cli->timeout_ms > 0u) ? cli->timeout_ms : 30000u;
    uint64_t start_ms = pal_time_ms();
    uint64_t last_prog_ms = start_ms;
    uint64_t offset = 0u;
    uint64_t total_size = 0u;
    bool have_total = false;
    bool have_mtime = false;
    uint64_t file_mtime_ms = 0u;
    bool remote_verified = false;
    bool invalidate_checkpoint = false;
    int ret = CLI_E_IO;

    sidecar_path[0] = '\0';
    tmp_path[0] = '\0';
    has_sidecar = make_get_sidecar_path(local_path, sidecar_path, sizeof(sidecar_path));

    if (resume && has_sidecar) {
        get_sidecar_t sc;
        if (load_get_sidecar(sidecar_path, local_path, remote_path, &sc)) {
            FILE *rfp = pal_file_open_rw_existing(sc.tmp_path);
            if (rfp != NULL) {
                uint64_t fsz = 0u;
                if (pal_file_stat_fp(rfp, &fsz, NULL) == 0 && fsz >= sc.offset &&
                    pal_file_truncate(rfp, sc.offset) == 0 &&
                    pal_file_seek(rfp, sc.offset) == 0) {
                    fp = rfp;
                    opslet_snprintf(tmp_path, sizeof(tmp_path), "%s", sc.tmp_path);
                    offset = sc.offset;
                    total_size = sc.size;
                    have_total = true;
                    have_mtime = sc.has_mtime;
                    file_mtime_ms = sc.mtime_ms;
                } else {
                    fclose(rfp);
                }
            }
        }
    }

    if (fp == NULL) {
        fp = open_local_tmp_file(local_path, tmp_path, sizeof(tmp_path), err);
        if (fp == NULL) {
            return CLI_E_IO;
        }
    }

    for (;;) {
        uint64_t req_end;
        int attempt = 0;
        bool skew_retried = false;
        bool range_ok = false;

        if (have_total) {
            if (offset >= total_size) {
                if (!remote_verified) {
                    invalidate_checkpoint = true;
                    set_cli_err(err, OPSLET_ERR_CONFLICT,
                                "cannot complete resumed download without remote verification");
                    ret = CLI_E_PROTO;
                    goto fail;
                }
                break;
            }
            req_end = (total_size - offset > CLI_HTTP_RANGE_CHUNK_BYTES)
                          ? (offset + CLI_HTTP_RANGE_CHUNK_BYTES - 1ULL)
                          : (total_size - 1ULL);
        } else {
            req_end = offset + CLI_HTTP_RANGE_CHUNK_BYTES - 1ULL;
        }

        while (attempt < CLI_HTTP_RANGE_MAX_RETRIES) {
            http_get_ctx_t ctx;
            struct mg_connection *c;
            char req_connect_url[4096];
            uint64_t expected_chunk_len;
            char chunk_sha[65];
            int rrc;

            if (attempt > 0) {
                uint64_t wait_until = pal_time_ms() + (500ULL << (attempt - 1));
                while (pal_time_ms() < wait_until) {
                    if (cli_sigint_pending()) {
                        set_cli_err(err, OPSLET_ERR_TIMEOUT, "download interrupted");
                        ret = CLI_E_INTERRUPTED;
                        goto fail;
                    }
                    mg_mgr_poll(&cli->mgr, 20);
                }
            }

            rrc = cli_ensure_host_resolved(cli, (uint32_t) idle_limit_ms, true, err);
            if (rrc != CLI_OK) {
                attempt++;
                if (attempt < CLI_HTTP_RANGE_MAX_RETRIES) {
                    continue;
                }
                ret = rrc;
                goto fail;
            }
            if (cli_build_connect_http_url(cli, url, req_connect_url, sizeof(req_connect_url)) != 0) {
                opslet_snprintf(req_connect_url, sizeof(req_connect_url), "%s", connect_url);
            }

            if (pal_file_truncate(fp, offset) != 0 || pal_file_seek(fp, offset) != 0) {
                invalidate_checkpoint = true;
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to seek local temp file");
                ret = CLI_E_IO;
                goto fail;
            }

            memset(&ctx, 0, sizeof(ctx));
            ctx.cli = cli;
            ctx.url = url;
            ctx.local_path = local_path;
            ctx.fp = fp;
            ctx.keep_fp_open = true;
            ctx.is_range_req = true;
            ctx.req_range_start = offset;
            ctx.req_range_end = req_end;
            ctx.progress_base = offset;
            ctx.progress_total = have_total ? total_size : 0u;
            ctx.show_progress = show_progress;
            ctx.start_ms = start_ms;
            ctx.last_prog_ms = last_prog_ms;
            ctx.last_active_ms = pal_time_ms();

            c = mg_http_connect(&cli->mgr, req_connect_url, http_get_ev_handler, &ctx);
            if (c == NULL) {
                cli_invalidate_host_resolved(cli);
                attempt++;
                if (attempt < CLI_HTTP_RANGE_MAX_RETRIES) {
                    continue;
                }
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to connect for HTTP ranged GET");
                ret = CLI_E_NET;
                goto fail;
            }

            while (!ctx.done) {
                if (cli_sigint_pending()) {
                    http_detach_conn(cli, c, ctx.conn_closed);
                    opslet_chacha20_wipe(&ctx.chacha);
                    free(ctx.err_body);
                    set_cli_err(err, OPSLET_ERR_TIMEOUT, "download interrupted");
                    ret = CLI_E_INTERRUPTED;
                    goto fail;
                }
                if (pal_time_ms() - ctx.last_active_ms >= idle_limit_ms) {
                    if (!ctx.conn_closed && (c->is_connecting || c->is_resolving || c->is_tls_hs)) {
                        cli_invalidate_host_resolved(cli);
                    }
                    free(ctx.err_body);
                    ctx.err_body = NULL;
                    ctx.http_status = 0;
                    opslet_snprintf(ctx.net_err, sizeof(ctx.net_err), "%s", "HTTP download timed out");
                    break;
                }
                mg_mgr_poll(&cli->mgr, 10);
            }
            http_detach_conn(cli, c, ctx.conn_closed);
            opslet_chacha20_wipe(&ctx.chacha);

            if (ctx.http_status == 401 && ctx.resp_sig_ok && ctx.clock_calibrated && !skew_retried) {
                skew_retried = true;
                free(ctx.err_body);
                continue;
            }
            if (ctx.http_status == 426) {
                free(ctx.err_body);
                set_cli_err(err, OPSLET_ERR_NOT_SUPPORTED, "HTTP GET requires WebSocket upgrade (426)");
                ret = CLI_INTERNAL_FALLBACK_WS;
                goto fail;
            }
            if (ctx.http_status == 401) {
                free(ctx.err_body);
                set_cli_err(err, OPSLET_ERR_UNAUTHORIZED, "unauthorized (HTTP 401; check token and encrypt mode)");
                ret = CLI_E_AUTH;
                goto fail;
            }
            if (ctx.http_status != 0 && !ctx.resp_sig_ok) {
                free(ctx.err_body);
                set_cli_err(err, OPSLET_ERR_UNAUTHORIZED, "invalid HTTP GET response signature");
                ret = CLI_E_AUTH;
                goto fail;
            }
            if (ctx.http_status != 206 || ctx.write_err || !ctx.body_complete ||
                !ctx.has_content_range) {
                if (!ctx.write_err &&
                    (ctx.http_status == 0 || (ctx.http_status == 206 && !ctx.body_complete) ||
                     ctx.http_status == 408 || ctx.http_status == 429 ||
                     ctx.http_status >= 500) &&
                    attempt + 1 < CLI_HTTP_RANGE_MAX_RETRIES) {
                    if (ctx.http_status == 0) {
                        cli_invalidate_host_resolved(cli);
                    }
                    free(ctx.err_body);
                    attempt++;
                    continue;
                }
                {
                    int code = OPSLET_ERR_INTERNAL_ERROR;
                    char msg[256];
                    if (ctx.net_err[0] != '\0') {
                        opslet_snprintf(msg, sizeof(msg), "%s", ctx.net_err);
                    } else if (ctx.http_status == 206 && !ctx.body_complete) {
                        opslet_snprintf(msg, sizeof(msg), "%s",
                                 "HTTP ranged GET truncated: connection closed before full chunk received");
                    } else {
                        opslet_snprintf(msg, sizeof(msg), "HTTP ranged GET failed (status %d)", ctx.http_status);
                    }
                    if (ctx.err_body != NULL && ctx.err_len > 0u) {
                        parse_http_file_err(ctx.err_body, ctx.err_len, &code, msg, sizeof(msg));
                    }
                    free(ctx.err_body);
                    set_cli_err(err, code, msg);
                    if (!ctx.write_err && http_get_status_invalidates_checkpoint(ctx.http_status)) {
                        invalidate_checkpoint = true;
                    }
                    ret = (ctx.http_status == 0 || (ctx.http_status == 206 && !ctx.body_complete))
                              ? CLI_E_NET
                              : CLI_E_RPC;
                    goto fail;
                }
            }
            free(ctx.err_body);

            expected_chunk_len = (ctx.resp_range_end - ctx.resp_range_start) + 1ULL;
            if (ctx.bytes_received != expected_chunk_len) {
                attempt++;
                if (attempt < CLI_HTTP_RANGE_MAX_RETRIES) {
                    continue;
                }
                set_cli_err(err, OPSLET_ERR_CHECKSUM_MISMATCH, "HTTP ranged GET chunk length mismatch");
                ret = CLI_E_CHECKSUM;
                goto fail;
            }
            opslet_sha256_final_hex(&ctx.sha_ctx, chunk_sha);
            if (ctx.expected_sha256[0] != '\0' &&
                !opslet_sha256_equal_hex(chunk_sha, ctx.expected_sha256)) {
                attempt++;
                if (attempt < CLI_HTTP_RANGE_MAX_RETRIES) {
                    continue;
                }
                set_cli_err(err, OPSLET_ERR_CHECKSUM_MISMATCH, "downloaded chunk SHA256 mismatch");
                ret = CLI_E_CHECKSUM;
                goto fail;
            }

            if (!have_total) {
                total_size = ctx.resp_total_size;
                have_total = true;
            } else if (ctx.resp_total_size != total_size) {
                invalidate_checkpoint = true;
                set_cli_err(err, OPSLET_ERR_CONFLICT,
                            "remote file size changed during ranged download");
                ret = CLI_E_CHECKSUM;
                goto fail;
            }
            if (ctx.has_resp_mtime) {
                if (!have_mtime) {
                    file_mtime_ms = ctx.resp_mtime_ms;
                    have_mtime = true;
                } else if (ctx.resp_mtime_ms != file_mtime_ms) {
                    invalidate_checkpoint = true;
                    set_cli_err(err, OPSLET_ERR_CONFLICT,
                                "remote file modified during ranged download");
                    ret = CLI_E_CHECKSUM;
                    goto fail;
                }
            }

            if (fflush(fp) != 0) {
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to flush downloaded range");
                ret = CLI_E_IO;
                goto fail;
            }
            offset += ctx.bytes_received;
            last_prog_ms = ctx.last_prog_ms;
            if (resume && has_sidecar && offset > 0u && offset < total_size) {
                save_get_sidecar(sidecar_path, remote_path, tmp_path, total_size,
                                 have_mtime, file_mtime_ms, offset);
            }
            remote_verified = true;
            range_ok = true;
            break;
        }
        if (!range_ok) {
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "HTTP ranged download failed");
            ret = CLI_E_NET;
            goto fail;
        }
        if (offset >= total_size) {
            break;
        }
    }

    if (!remote_verified) {
        invalidate_checkpoint = true;
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR,
                    "HTTP ranged download completed without remote verification");
        ret = CLI_E_PROTO;
        goto fail;
    }

    if (fflush(fp) != 0) {
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to flush downloaded file");
        ret = CLI_E_IO;
        goto fail;
    }
    fclose(fp);
    fp = NULL;

    if (pal_file_atomic_rename(tmp_path, local_path) != 0) {
        (void) pal_file_remove(tmp_path);
        if (has_sidecar) {
            (void) pal_file_remove(sidecar_path);
        }
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to rename downloaded file into place");
        return CLI_E_IO;
    }
    if (has_sidecar) {
        (void) pal_file_remove(sidecar_path);
    }

    if (show_progress) {
        print_progress("Downloading:", offset, total_size, start_ms, true);
    }

    out_res->size = offset;
    opslet_snprintf(out_res->proto_used, sizeof(out_res->proto_used), "%s", "http");
    return CLI_OK;

fail:
    {
        bool preserve = resume && !invalidate_checkpoint &&
                        has_sidecar && have_total &&
                        offset > 0u && offset < total_size;
        if (fp != NULL) {
            if (preserve) {
                (void) fflush(fp);
                if (pal_file_truncate(fp, offset) != 0) {
                    preserve = false;
                }
            }
            fclose(fp);
        }
        if (preserve) {
            save_get_sidecar(sidecar_path, remote_path, tmp_path, total_size,
                             have_mtime, file_mtime_ms, offset);
        } else {
            if (tmp_path[0] != '\0') {
                (void) pal_file_remove(tmp_path);
            }
            if (has_sidecar) {
                (void) pal_file_remove(sidecar_path);
            }
        }
    }
    return ret;
}

static int file_get_http(cli_client_t *cli, const char *remote_path, const char *local_path,
                         bool resume, bool show_progress, cli_file_result_t *out_res,
                         cli_err_t *err) {
    char enc_path[3072];
    char url[4096];
    char connect_url[4096];
    char sidecar_path[1280];
    http_get_ctx_t ctx;
    struct mg_connection *c;
    char actual_sha[65];
    uint64_t idle_limit_ms = (cli->timeout_ms > 0u) ? cli->timeout_ms : 30000u;
    int rrc;

    rrc = cli_ensure_host_resolved(cli, (uint32_t) idle_limit_ms, true, err);
    if (rrc != CLI_OK) {
        return rrc;
    }

    if (url_encode(remote_path, enc_path, sizeof(enc_path)) != 0) {
        set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "remote path too long");
        return CLI_E_PROTO;
    }
    opslet_snprintf(url, sizeof(url), "%s/v1/file?path=%s", cli->http_base, enc_path);
    if (cli_build_connect_http_url(cli, url, connect_url, sizeof(connect_url)) != 0) {
        set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "request URL too long");
        return CLI_E_PROTO;
    }

    /* If --resume finds a valid partial download sidecar, jump directly to ranged resume */
    if (resume && make_get_sidecar_path(local_path, sidecar_path, sizeof(sidecar_path))) {
        get_sidecar_t sc;
        if (load_get_sidecar(sidecar_path, local_path, remote_path, &sc)) {
            return file_get_http_ranged(cli, url, connect_url, remote_path, local_path,
                                        resume, show_progress, out_res, err);
        }
    }

    {
        int attempt;
        for (attempt = 0; attempt < 2; attempt++) {
            memset(&ctx, 0, sizeof(ctx));
            ctx.cli = cli;
            ctx.url = url;
            ctx.local_path = local_path;
            ctx.show_progress = show_progress;
            ctx.start_ms = pal_time_ms();
            ctx.last_prog_ms = ctx.start_ms;
            ctx.last_active_ms = ctx.start_ms;

            c = mg_http_connect(&cli->mgr, connect_url, http_get_ev_handler, &ctx);
            if (c == NULL) {
                cli_invalidate_host_resolved(cli);
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to connect for HTTP GET");
                return CLI_E_NET;
            }

            while (!ctx.done) {
                if (cli_sigint_pending()) {
                    http_detach_conn(cli, c, ctx.conn_closed);
                    opslet_chacha20_wipe(&ctx.chacha);
                    if (ctx.fp != NULL) fclose(ctx.fp);
                    if (ctx.tmp_path[0] != '\0') (void) pal_file_remove(ctx.tmp_path);
                    free(ctx.err_body);
                    set_cli_err(err, OPSLET_ERR_TIMEOUT, "download interrupted");
                    return CLI_E_INTERRUPTED;
                }
                if (pal_time_ms() - ctx.last_active_ms >= idle_limit_ms) {
                    if (!ctx.conn_closed && (c->is_connecting || c->is_resolving || c->is_tls_hs)) {
                        cli_invalidate_host_resolved(cli);
                    }
                    http_detach_conn(cli, c, ctx.conn_closed);
                    opslet_chacha20_wipe(&ctx.chacha);
                    if (ctx.fp != NULL) fclose(ctx.fp);
                    if (ctx.tmp_path[0] != '\0') (void) pal_file_remove(ctx.tmp_path);
                    free(ctx.err_body);
                    set_cli_err(err, OPSLET_ERR_TIMEOUT, "HTTP download timed out");
                    return CLI_E_TIMEOUT;
                }
                mg_mgr_poll(&cli->mgr, 10);
            }
            http_detach_conn(cli, c, ctx.conn_closed);
            opslet_chacha20_wipe(&ctx.chacha);

            if (ctx.http_status == 401 && ctx.resp_sig_ok && ctx.clock_calibrated && attempt == 0) {
                if (ctx.fp != NULL) fclose(ctx.fp);
                if (ctx.tmp_path[0] != '\0') (void) pal_file_remove(ctx.tmp_path);
                free(ctx.err_body);
                continue;
            }
            break;
        }
    }

    if (ctx.http_status == 0) {
        cli_invalidate_host_resolved(cli);
    }

    if (ctx.http_status == 426) {
        if (ctx.fp != NULL) fclose(ctx.fp);
        if (ctx.tmp_path[0] != '\0') (void) pal_file_remove(ctx.tmp_path);
        free(ctx.err_body);
        set_cli_err(err, OPSLET_ERR_NOT_SUPPORTED, "HTTP GET requires WebSocket upgrade (426)");
        return CLI_INTERNAL_FALLBACK_WS;
    }
    if (ctx.http_status == 401) {
        if (ctx.fp != NULL) fclose(ctx.fp);
        if (ctx.tmp_path[0] != '\0') (void) pal_file_remove(ctx.tmp_path);
        free(ctx.err_body);
        set_cli_err(err, OPSLET_ERR_UNAUTHORIZED, "unauthorized (HTTP 401; check token and encrypt mode)");
        return CLI_E_AUTH;
    }
    if (ctx.http_status != 0 && !ctx.resp_sig_ok) {
        if (ctx.fp != NULL) fclose(ctx.fp);
        if (ctx.tmp_path[0] != '\0') (void) pal_file_remove(ctx.tmp_path);
        free(ctx.err_body);
        set_cli_err(err, OPSLET_ERR_UNAUTHORIZED, "invalid HTTP GET response signature");
        return CLI_E_AUTH;
    }
    if (ctx.http_status == 413) {
        if (ctx.fp != NULL) fclose(ctx.fp);
        if (ctx.tmp_path[0] != '\0') (void) pal_file_remove(ctx.tmp_path);
        free(ctx.err_body);
        return file_get_http_ranged(cli, url, connect_url, remote_path, local_path,
                                    resume, show_progress, out_res, err);
    }
    if (ctx.http_status != 200 || ctx.write_err || !ctx.body_complete || ctx.fp == NULL) {
        int code = OPSLET_ERR_INTERNAL_ERROR;
        char msg[256];
        if (ctx.fp != NULL) {
            fclose(ctx.fp);
            ctx.fp = NULL;
        }
        if (ctx.tmp_path[0] != '\0') {
            (void) pal_file_remove(ctx.tmp_path);
        }
        if (ctx.net_err[0] != '\0') {
            opslet_snprintf(msg, sizeof(msg), "%s", ctx.net_err);
        } else if (ctx.http_status == 200 && !ctx.body_complete) {
            opslet_snprintf(msg, sizeof(msg), "%s",
                     "HTTP GET truncated: connection closed before full body received");
        } else {
            opslet_snprintf(msg, sizeof(msg), "HTTP GET failed (status %d)", ctx.http_status);
        }
        if (ctx.err_body != NULL && ctx.err_len > 0u) {
            parse_http_file_err(ctx.err_body, ctx.err_len, &code, msg, sizeof(msg));
        }
        free(ctx.err_body);
        set_cli_err(err, code, msg);
        return (ctx.http_status == 0 || (ctx.http_status == 200 && !ctx.body_complete))
                   ? CLI_E_NET
                   : CLI_E_RPC;
    }
    free(ctx.err_body);

    if (fflush(ctx.fp) != 0) {
        fclose(ctx.fp);
        (void) pal_file_remove(ctx.tmp_path);
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to flush downloaded file");
        return CLI_E_IO;
    }
    fclose(ctx.fp);
    ctx.fp = NULL;

    opslet_sha256_final_hex(&ctx.sha_ctx, actual_sha);
    if (ctx.expected_sha256[0] != '\0' &&
        !opslet_sha256_equal_hex(actual_sha, ctx.expected_sha256)) {
        (void) pal_file_remove(ctx.tmp_path);
        set_cli_err(err, OPSLET_ERR_CHECKSUM_MISMATCH, "downloaded file SHA256 mismatch");
        return CLI_E_CHECKSUM;
    }

    if (pal_file_atomic_rename(ctx.tmp_path, local_path) != 0) {
        (void) pal_file_remove(ctx.tmp_path);
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to rename downloaded file into place");
        return CLI_E_IO;
    }
    if (make_get_sidecar_path(local_path, sidecar_path, sizeof(sidecar_path))) {
        (void) pal_file_remove(sidecar_path);
    }

    if (show_progress) {
        print_progress("Downloading:", ctx.bytes_received, ctx.bytes_received, ctx.start_ms, true);
    }

    out_res->size = ctx.bytes_received;
    opslet_snprintf(out_res->proto_used, sizeof(out_res->proto_used), "%s", "http");
    return CLI_OK;
}

/* =========================================================================
 * File GET: WS / MQTT streaming with segment SHA-256, cumulative ACK & resume
 * ========================================================================= */

typedef struct {
    bool     used;
    uint32_t seg_idx;
    uint64_t offset;
    uint64_t len;
    char     sha256[65];
    bool     eof;
} cli_seg_hash_pend_t;

typedef struct {
    char                xfer_id[64];
    uint32_t            stream_id;
    uint64_t            expected_size;
    bool                has_expected_size;
    uint64_t            expected_mtime_ms;
    bool                has_expected_mtime;
    uint32_t            segment_size;
    uint32_t            ack_interval;
    uint32_t            expected_seq;
    uint64_t            bytes_received;
    uint64_t            confirmed_offset;
    FILE               *fp;

    /* Per-segment SHA-256 verification */
    uint32_t            seg_idx;
    uint32_t            rx_seg_idx;
    uint64_t            seg_start_offset;
    uint64_t            seg_bytes_received;
    opslet_sha256_t     seg_sha_ctx;
    cli_seg_hash_pend_t completed_segs[CLI_SEG_HASH_PEND_CAP];
    cli_seg_hash_pend_t pend_hashes[CLI_SEG_HASH_PEND_CAP];

    /* Cumulative ACK state */
    uint32_t            unacked_chunks;
    uint32_t            last_rx_seq;
    bool                has_unacked_seq;
    uint64_t            first_unacked_ms;

    /* Sidecar persistence */
    bool                save_sidecar;
    const char         *sidecar_path;
    const char         *remote_path;
    const char         *tmp_path;

    bool                show_progress;
    uint64_t            start_ms;
    uint64_t            last_prog_ms;
    uint64_t            last_rx_ms;

    bool                eof_received;
    bool                eof_verified;
    bool                done_event;
    bool                failed;
    bool                recoverable_err;
    bool                invalidate_checkpoint;
    int                 err_code;
    char                err_msg[256];
} ws_get_ctx_t;

static bool ws_get_err_invalidates_checkpoint(int ec) {
    return ec == OPSLET_ERR_CONFLICT ||
           ec == OPSLET_ERR_NOT_FOUND ||
           ec == OPSLET_ERR_BAD_REQUEST;
}

static int ws_get_flush_ack(cli_client_t *cli, ws_get_ctx_t *gc, bool is_eof) {
    opslet_frame_hdr_t ack;
    if (!gc->has_unacked_seq) {
        return 0;
    }
    ack.ver = OPSLET_PROTO_VER;
    ack.flags = is_eof ? (uint8_t) (OPSLET_FLAG_ACK | OPSLET_FLAG_EOF) : OPSLET_FLAG_ACK;
    ack.kind = (uint8_t) OPSLET_KIND_FILE_ACK;
    ack.stream_id = gc->stream_id;
    ack.seq = gc->last_rx_seq;
    ack.len = 0u;
    if (ws_send_binary_frame(cli, &ack, NULL) != 0) {
        return -1;
    }
    gc->unacked_chunks = 0u;
    gc->has_unacked_seq = false;
    gc->first_unacked_ms = 0u;
    return 0;
}

static void ws_send_file_seg_ack(cli_client_t *cli, const char *xfer_id, uint32_t stream_id,
                                 uint32_t seg_idx, uint64_t confirmed_offset) {
    opslet_jbuf_t jb;
    char *data;
    char ev_id[32];
    size_t len = 0u;
    char *msg;

    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"xfer_id\":");
    (void) opslet_jbuf_append_json_cstr(&jb, xfer_id);
    (void) opslet_jbuf_append_cstr(&jb, ",\"stream_id\":");
    (void) opslet_jbuf_append_u64(&jb, stream_id);
    (void) opslet_jbuf_append_cstr(&jb, ",\"seg_idx\":");
    (void) opslet_jbuf_append_u64(&jb, seg_idx);
    (void) opslet_jbuf_append_cstr(&jb, ",\"confirmed_offset\":");
    (void) opslet_jbuf_append_u64(&jb, confirmed_offset);
    (void) opslet_jbuf_append_char(&jb, '}');

    data = opslet_jbuf_detach(&jb, NULL);
    if (data == NULL) {
        return;
    }
    next_req_id(cli, ev_id, sizeof(ev_id));
    msg = opslet_envelope_build_event(ev_id, "file.seg.ack", (int64_t) pal_wall_time_ms(),
                                      data, &len);
    free(data);
    if (msg != NULL) {
        (void) ws_send_text(cli, msg, len);
        free(msg);
    }
}

static void ws_get_try_verify_seg(cli_client_t *cli, ws_get_ctx_t *gc) {
    while (!gc->failed) {
        size_t i;
        int cs_idx = -1;
        int ph_idx = -1;
        bool is_eof;
        uint64_t seg_offset;
        uint64_t seg_len;
        uint64_t next_confirmed;

        for (i = 0u; i < CLI_SEG_HASH_PEND_CAP; i++) {
            if (gc->completed_segs[i].used && gc->completed_segs[i].seg_idx == gc->seg_idx) {
                cs_idx = (int) i;
                break;
            }
        }
        for (i = 0u; i < CLI_SEG_HASH_PEND_CAP; i++) {
            if (gc->pend_hashes[i].used && gc->pend_hashes[i].seg_idx == gc->seg_idx) {
                ph_idx = (int) i;
                break;
            }
        }
        if (cs_idx < 0 || ph_idx < 0) {
            return;
        }

        seg_offset = gc->completed_segs[cs_idx].offset;
        seg_len = gc->completed_segs[cs_idx].len;
        is_eof = gc->completed_segs[cs_idx].eof;

        if (gc->pend_hashes[ph_idx].offset != seg_offset ||
            gc->pend_hashes[ph_idx].len != seg_len ||
            gc->pend_hashes[ph_idx].eof != is_eof ||
            !opslet_sha256_equal_hex(gc->completed_segs[cs_idx].sha256,
                                     gc->pend_hashes[ph_idx].sha256)) {
            gc->failed = true;
            gc->recoverable_err = true;
            gc->err_code = OPSLET_ERR_CHECKSUM_MISMATCH;
            opslet_snprintf(gc->err_msg, sizeof(gc->err_msg), "segment %u SHA256 mismatch",
                     (unsigned) gc->seg_idx);
            return;
        }

        if (seg_offset != gc->confirmed_offset || seg_len > UINT64_MAX - seg_offset) {
            gc->failed = true;
            gc->recoverable_err = true;
            gc->err_code = OPSLET_ERR_CHECKSUM_MISMATCH;
            opslet_snprintf(gc->err_msg, sizeof(gc->err_msg), "segment %u offset mismatch",
                     (unsigned) gc->seg_idx);
            return;
        }
        next_confirmed = seg_offset + seg_len;

        if (!is_eof &&
            (seg_len != (uint64_t) gc->segment_size ||
             (gc->has_expected_size && next_confirmed > gc->expected_size))) {
            gc->failed = true;
            gc->recoverable_err = true;
            gc->err_code = OPSLET_ERR_CHECKSUM_MISMATCH;
            opslet_snprintf(gc->err_msg, sizeof(gc->err_msg), "segment %u length mismatch",
                     (unsigned) gc->seg_idx);
            return;
        }

        if (is_eof && gc->has_expected_size && next_confirmed != gc->expected_size) {
            gc->failed = true;
            gc->recoverable_err = true;
            gc->err_code = OPSLET_ERR_CHECKSUM_MISMATCH;
            opslet_snprintf(gc->err_msg, sizeof(gc->err_msg), "%s", "downloaded file size mismatch");
            return;
        }

        if (fflush(gc->fp) != 0) {
            gc->failed = true;
            gc->err_code = OPSLET_ERR_INTERNAL_ERROR;
            opslet_snprintf(gc->err_msg, sizeof(gc->err_msg), "%s", "disk flush error");
            return;
        }

        gc->confirmed_offset = next_confirmed;
        gc->completed_segs[cs_idx].used = false;
        gc->pend_hashes[ph_idx].used = false;

        ws_send_file_seg_ack(cli, gc->xfer_id, gc->stream_id, gc->seg_idx, gc->confirmed_offset);

        if (!is_eof && gc->save_sidecar && gc->has_expected_size &&
            gc->confirmed_offset > 0u && gc->confirmed_offset < gc->expected_size &&
            gc->tmp_path != NULL && gc->tmp_path[0] != '\0') {
            save_get_sidecar(gc->sidecar_path, gc->remote_path, gc->tmp_path, gc->expected_size,
                             gc->has_expected_mtime, gc->expected_mtime_ms, gc->confirmed_offset);
        }

        gc->seg_idx++;
        if (is_eof) {
            opslet_frame_hdr_t eof_ack;
            eof_ack.ver = OPSLET_PROTO_VER;
            eof_ack.flags = (uint8_t) (OPSLET_FLAG_ACK | OPSLET_FLAG_EOF);
            eof_ack.kind = (uint8_t) OPSLET_KIND_FILE_ACK;
            eof_ack.stream_id = gc->stream_id;
            eof_ack.seq = gc->last_rx_seq;
            eof_ack.len = 0u;
            (void) ws_send_binary_frame(cli, &eof_ack, NULL);
            gc->unacked_chunks = 0u;
            gc->has_unacked_seq = false;
            gc->first_unacked_ms = 0u;
            gc->eof_verified = true;
            return;
        }
    }
}

static void ws_get_msg_cb(cli_client_t *cli, const struct mg_ws_message *wm, void *ctx) {
    ws_get_ctx_t *gc = (ws_get_ctx_t *) ctx;
    uint8_t op;

    if (wm == NULL || gc->failed) {
        return;
    }
    op = wm->flags & 0x0Fu;

    if (op == WEBSOCKET_OP_BINARY) {
        opslet_frame_view_t frame;
        bool is_eof;
        bool seg_completed = false;
        uint64_t now_ms;

        if (opslet_frame_decode_one((const uint8_t *) wm->data.buf, wm->data.len, &frame) != OPSLET_OK) {
            return;
        }
        if (frame.hdr.stream_id != gc->stream_id ||
            frame.hdr.kind != (uint8_t) OPSLET_KIND_FILE_CHUNK) {
            return;
        }

        now_ms = pal_time_ms();
        gc->last_rx_ms = now_ms;
        if ((frame.hdr.flags & OPSLET_FLAG_ERR) != 0u) {
            gc->failed = true;
            gc->recoverable_err = true;
            gc->err_code = OPSLET_ERR_INTERNAL_ERROR;
            opslet_snprintf(gc->err_msg, sizeof(gc->err_msg), "%s", "remote stream error during download");
            return;
        }
        if (gc->eof_received) {
            gc->failed = true;
            gc->invalidate_checkpoint = true;
            gc->err_code = OPSLET_ERR_BAD_REQUEST;
            opslet_snprintf(gc->err_msg, sizeof(gc->err_msg), "%s", "chunk received after eof");
            return;
        }
        if (frame.hdr.seq != gc->expected_seq) {
            gc->failed = true;
            gc->recoverable_err = true;
            gc->err_code = OPSLET_ERR_BAD_REQUEST;
            opslet_snprintf(gc->err_msg, sizeof(gc->err_msg), "%s", "out-of-order file chunk sequence");
            return;
        }
        if (frame.hdr.len > 0u && frame.payload != NULL) {
            uint64_t flen = (uint64_t) frame.hdr.len;
            if (gc->has_expected_size &&
                (flen > gc->expected_size || gc->bytes_received > gc->expected_size - flen)) {
                gc->failed = true;
                gc->invalidate_checkpoint = true;
                gc->err_code = OPSLET_ERR_CHECKSUM_MISMATCH;
                opslet_snprintf(gc->err_msg, sizeof(gc->err_msg), "%s",
                         "downloaded file exceeds expected size");
                return;
            }
            if (gc->seg_bytes_received + flen > (uint64_t) gc->segment_size) {
                gc->failed = true;
                gc->recoverable_err = true;
                gc->err_code = OPSLET_ERR_BAD_REQUEST;
                opslet_snprintf(gc->err_msg, sizeof(gc->err_msg), "%s", "chunk crosses segment boundary");
                return;
            }
            if (fwrite(frame.payload, 1, (size_t) frame.hdr.len, gc->fp) != (size_t) frame.hdr.len) {
                gc->failed = true;
                gc->err_code = OPSLET_ERR_INTERNAL_ERROR;
                opslet_snprintf(gc->err_msg, sizeof(gc->err_msg), "%s", "disk write error");
                return;
            }
            opslet_sha256_update(&gc->seg_sha_ctx, frame.payload, (size_t) frame.hdr.len);
            gc->bytes_received += flen;
            gc->seg_bytes_received += flen;
        }
        gc->expected_seq++;

        is_eof = (frame.hdr.flags & OPSLET_FLAG_EOF) != 0u;
        if (is_eof) {
            gc->eof_received = true;
        }
        if (is_eof || gc->seg_bytes_received >= (uint64_t) gc->segment_size) {
            char actual_sha[65];
            size_t i;
            bool stored = false;
            opslet_sha256_final_hex(&gc->seg_sha_ctx, actual_sha);
            for (i = 0u; i < CLI_SEG_HASH_PEND_CAP; i++) {
                if (!gc->completed_segs[i].used) {
                    gc->completed_segs[i].used = true;
                    gc->completed_segs[i].seg_idx = gc->rx_seg_idx;
                    gc->completed_segs[i].offset = gc->seg_start_offset;
                    gc->completed_segs[i].len = gc->seg_bytes_received;
                    memcpy(gc->completed_segs[i].sha256, actual_sha, 65u);
                    gc->completed_segs[i].eof = is_eof;
                    stored = true;
                    break;
                }
            }
            if (!stored) {
                gc->failed = true;
                gc->recoverable_err = true;
                gc->err_code = OPSLET_ERR_BAD_REQUEST;
                opslet_snprintf(gc->err_msg, sizeof(gc->err_msg), "%s", "too many unverified segments");
                return;
            }
            gc->rx_seg_idx++;
            gc->seg_start_offset = gc->bytes_received;
            gc->seg_bytes_received = 0u;
            opslet_sha256_init(&gc->seg_sha_ctx);
            seg_completed = true;
        }

        if (!gc->has_unacked_seq) {
            gc->first_unacked_ms = now_ms;
        }
        gc->last_rx_seq = frame.hdr.seq;
        gc->has_unacked_seq = true;
        gc->unacked_chunks++;

        /* Flush normal cumulative ACK (never FLAG_EOF until final segment passes verification) */
        if (is_eof || seg_completed || gc->unacked_chunks >= gc->ack_interval) {
            if (ws_get_flush_ack(cli, gc, false) != 0) {
                gc->failed = true;
                gc->recoverable_err = true;
                gc->err_code = OPSLET_ERR_INTERNAL_ERROR;
                opslet_snprintf(gc->err_msg, sizeof(gc->err_msg), "%s", "failed to send file ACK");
                return;
            }
        }

        if (seg_completed) {
            ws_get_try_verify_seg(cli, gc);
        }
        if (gc->show_progress && (now_ms - gc->last_prog_ms >= 100ULL)) {
            print_progress("Downloading:", gc->bytes_received, gc->expected_size,
                           gc->start_ms, false);
            gc->last_prog_ms = now_ms;
        }
    } else if (op == WEBSOCKET_OP_TEXT) {
        opslet_envelope_t env;
        if (opslet_envelope_parse(wm->data.buf, wm->data.len, &env) != OPSLET_OK) {
            return;
        }
        if (strcmp(env.type, "event") == 0 && env.raw_data_json != NULL) {
            char ev_xid[64];
            uint32_t ev_sid = 0u;
            ev_xid[0] = '\0';
            (void) opslet_json_get_str(env.raw_data_json, env.raw_data_len, "xfer_id",
                                       ev_xid, sizeof(ev_xid));
            (void) opslet_json_get_u32(env.raw_data_json, env.raw_data_len, "stream_id", &ev_sid);

            if ((gc->xfer_id[0] != '\0' && strcmp(ev_xid, gc->xfer_id) == 0) ||
                ev_sid == gc->stream_id) {
                gc->last_rx_ms = pal_time_ms();
                if (strcmp(env.op, "file.seg.hash") == 0) {
                    uint32_t sidx = 0u;
                    uint64_t soff = 0u;
                    uint64_t slen = 0u;
                    char ssha[65];
                    bool seof = false;
                    ssha[0] = '\0';
                    if (opslet_json_get_u32(env.raw_data_json, env.raw_data_len, "seg_idx", &sidx) == OPSLET_OK &&
                        opslet_json_get_u64(env.raw_data_json, env.raw_data_len, "offset", &soff) == OPSLET_OK &&
                        opslet_json_get_u64(env.raw_data_json, env.raw_data_len, "len", &slen) == OPSLET_OK &&
                        opslet_json_get_str(env.raw_data_json, env.raw_data_len, "sha256",
                                            ssha, sizeof(ssha)) == OPSLET_OK &&
                        opslet_sha256_valid_hex(ssha)) {
                        size_t i;
                        bool dup = false;
                        bool stored = false;
                        (void) opslet_json_get_bool(env.raw_data_json, env.raw_data_len, "eof", &seof);
                        if (sidx < gc->seg_idx) {
                            opslet_envelope_free(&env);
                            return;
                        }
                        for (i = 0u; i < CLI_SEG_HASH_PEND_CAP; i++) {
                            if (gc->pend_hashes[i].used && gc->pend_hashes[i].seg_idx == sidx) {
                                dup = true;
                                break;
                            }
                        }
                        if (!dup) {
                            for (i = 0u; i < CLI_SEG_HASH_PEND_CAP; i++) {
                                if (!gc->pend_hashes[i].used) {
                                    gc->pend_hashes[i].used = true;
                                    gc->pend_hashes[i].seg_idx = sidx;
                                    gc->pend_hashes[i].offset = soff;
                                    gc->pend_hashes[i].len = slen;
                                    opslet_snprintf(gc->pend_hashes[i].sha256, sizeof(gc->pend_hashes[i].sha256), "%s", ssha);
                                    gc->pend_hashes[i].eof = seof;
                                    stored = true;
                                    break;
                                }
                            }
                            if (!stored) {
                                gc->failed = true;
                                gc->recoverable_err = true;
                                gc->err_code = OPSLET_ERR_BAD_REQUEST;
                                opslet_snprintf(gc->err_msg, sizeof(gc->err_msg), "%s",
                                         "too many pending segment hashes");
                                opslet_envelope_free(&env);
                                return;
                            }
                        }
                        ws_get_try_verify_seg(cli, gc);
                    }
                } else if (strcmp(env.op, "file.done") == 0) {
                    gc->done_event = true;
                } else if (strcmp(env.op, "file.abort") == 0) {
                    int ec = OPSLET_ERR_INTERNAL_ERROR;
                    (void) opslet_json_get_int(env.raw_data_json, env.raw_data_len, "code", &ec);
                    if (opslet_json_get_str(env.raw_data_json, env.raw_data_len, "reason",
                                            gc->err_msg, sizeof(gc->err_msg)) != OPSLET_OK) {
                        opslet_snprintf(gc->err_msg, sizeof(gc->err_msg), "%s", "remote aborted transfer");
                    }
                    gc->err_code = ec;
                    if (ws_get_err_invalidates_checkpoint(ec)) {
                        gc->invalidate_checkpoint = true;
                    }
                    gc->failed = true;
                }
            }
        }
        opslet_envelope_free(&env);
    }
}

typedef struct {
    uint32_t stream_id;
    uint8_t *raw;
    size_t   len;
} ws_get_early_frame_t;

typedef struct {
    const char           *req_id;
    bool                  is_mqtt;
    bool                  got_resp;
    opslet_envelope_t     resp_env;
    ws_get_ctx_t         *gc;
    const char           *local_path;
    char                 *tmp_path;
    size_t                tmp_cap;
    cli_err_t            *err;
    ws_get_early_frame_t *early_frames;
    size_t                early_count;
    size_t                early_cap;
    size_t                early_bytes;
} ws_get_init_wrap_t;

static void ws_get_early_free(ws_get_init_wrap_t *w) {
    size_t i;
    if (w->early_frames != NULL) {
        for (i = 0u; i < w->early_count; i++) {
            free(w->early_frames[i].raw);
        }
        free(w->early_frames);
        w->early_frames = NULL;
    }
    w->early_count = 0u;
    w->early_cap = 0u;
    w->early_bytes = 0u;
}

static void ws_get_early_push(ws_get_init_wrap_t *w, const struct mg_ws_message *wm) {
    opslet_frame_view_t frame;
    uint8_t *copy;

    if (wm->data.buf == NULL || wm->data.len == 0u) {
        return;
    }
    if (opslet_frame_decode_one((const uint8_t *) wm->data.buf, wm->data.len, &frame) != OPSLET_OK) {
        return;
    }
    if (frame.hdr.stream_id == 0u || frame.hdr.kind != (uint8_t) OPSLET_KIND_FILE_CHUNK) {
        return;
    }
    if (w->early_count >= CLI_MQTT_GET_EARLY_FRAME_MAX ||
        wm->data.len > CLI_MQTT_GET_EARLY_BYTES_MAX ||
        w->early_bytes > CLI_MQTT_GET_EARLY_BYTES_MAX - wm->data.len) {
        return;
    }
    if (w->early_count == w->early_cap) {
        size_t new_cap = (w->early_cap == 0u) ? 16u : (w->early_cap * 2u);
        ws_get_early_frame_t *nf;
        if (new_cap > CLI_MQTT_GET_EARLY_FRAME_MAX) {
            new_cap = CLI_MQTT_GET_EARLY_FRAME_MAX;
        }
        nf = (ws_get_early_frame_t *) realloc(w->early_frames, new_cap * sizeof(*nf));
        if (nf == NULL) {
            return;
        }
        w->early_frames = nf;
        w->early_cap = new_cap;
    }
    copy = (uint8_t *) malloc(wm->data.len);
    if (copy == NULL) {
        return;
    }
    memcpy(copy, wm->data.buf, wm->data.len);
    w->early_frames[w->early_count].stream_id = frame.hdr.stream_id;
    w->early_frames[w->early_count].raw = copy;
    w->early_frames[w->early_count].len = wm->data.len;
    w->early_count++;
    w->early_bytes += wm->data.len;
}

static void ws_get_early_replay(cli_client_t *cli, ws_get_init_wrap_t *w) {
    size_t i;
    if (!w->gc->failed && w->gc->stream_id != 0u && w->gc->fp != NULL) {
        for (i = 0u; i < w->early_count && !w->gc->failed; i++) {
            const ws_get_early_frame_t *ef = &w->early_frames[i];
            if (ef->stream_id == w->gc->stream_id) {
                struct mg_ws_message fake_wm;
                memset(&fake_wm, 0, sizeof(fake_wm));
                fake_wm.data.buf = (char *) ef->raw;
                fake_wm.data.len = ef->len;
                fake_wm.flags = WEBSOCKET_OP_BINARY;
                ws_get_msg_cb(cli, &fake_wm, w->gc);
            }
        }
    }
    ws_get_early_free(w);
}

static void ws_get_combined_cb(cli_client_t *cli, const struct mg_ws_message *wm, void *ctx) {
    ws_get_init_wrap_t *w = (ws_get_init_wrap_t *) ctx;
    uint8_t op;

    if (wm == NULL) {
        return;
    }
    op = wm->flags & 0x0Fu;

    if (!w->got_resp && op == WEBSOCKET_OP_BINARY) {
        if (w->is_mqtt) {
            ws_get_early_push(w, wm);
        }
        return;
    }

    if (!w->got_resp && op == WEBSOCKET_OP_TEXT) {
        opslet_envelope_t env;
        if (opslet_envelope_parse(wm->data.buf, wm->data.len, &env) == OPSLET_OK) {
            if (strcmp(env.type, "resp") == 0 && strcmp(env.id, w->req_id) == 0) {
                w->got_resp = true;
                w->resp_env = env;
                if (!env.has_err && env.raw_data_json != NULL) {
                    uint64_t resp_offset = 0u;
                    uint64_t resp_size = 0u;
                    uint64_t resp_mtime = 0u;
                    uint32_t resp_seg_sz = CLI_STREAM_SEG_BYTES;
                    uint32_t resp_ack_iv = 1u;

                    uint64_t req_confirmed = w->gc->confirmed_offset;
                    bool got_size = (opslet_json_get_u64(env.raw_data_json, env.raw_data_len, "size",
                                                         &resp_size) == OPSLET_OK);
                    int mtime_rc = opslet_json_get_u64(env.raw_data_json, env.raw_data_len, "mtime_ms",
                                                       &resp_mtime);
                    bool got_mtime = (mtime_rc == OPSLET_OK);

                    int off_rc;

                    (void) opslet_json_get_str(env.raw_data_json, env.raw_data_len, "xfer_id",
                                               w->gc->xfer_id, sizeof(w->gc->xfer_id));
                    (void) opslet_json_get_u32(env.raw_data_json, env.raw_data_len, "stream_id",
                                               &w->gc->stream_id);
                    off_rc = opslet_json_get_u64(env.raw_data_json, env.raw_data_len, "offset",
                                                 &resp_offset);
                    (void) opslet_json_get_u32(env.raw_data_json, env.raw_data_len, "segment_size",
                                               &resp_seg_sz);
                    (void) opslet_json_get_u32(env.raw_data_json, env.raw_data_len, "ack_interval",
                                               &resp_ack_iv);

                    if ((off_rc != OPSLET_OK && off_rc != OPSLET_E_NOT_FOUND) ||
                        resp_offset != req_confirmed) {
                        w->gc->failed = true;
                        w->gc->invalidate_checkpoint = true;
                        w->gc->err_code = OPSLET_ERR_BAD_REQUEST;
                        opslet_snprintf(w->gc->err_msg, sizeof(w->gc->err_msg), "%s",
                                 req_confirmed > 0u
                                     ? "resume offset mismatch in file.get.init response"
                                     : "unexpected non-zero offset in file.get.init response");
                        ws_get_early_free(w);
                        return;
                    }
                    if (!got_size) {
                        w->gc->failed = true;
                        w->gc->err_code = OPSLET_ERR_BAD_REQUEST;
                        opslet_snprintf(w->gc->err_msg, sizeof(w->gc->err_msg), "%s",
                                 "missing size in file.get.init response");
                        ws_get_early_free(w);
                        return;
                    }
                    if (mtime_rc != OPSLET_OK && mtime_rc != OPSLET_E_NOT_FOUND) {
                        w->gc->failed = true;
                        w->gc->err_code = OPSLET_ERR_BAD_REQUEST;
                        opslet_snprintf(w->gc->err_msg, sizeof(w->gc->err_msg), "%s",
                                 "invalid mtime_ms in file.get.init response");
                        ws_get_early_free(w);
                        return;
                    }
                    if (resp_size < req_confirmed) {
                        w->gc->failed = true;
                        w->gc->invalidate_checkpoint = true;
                        w->gc->err_code = OPSLET_ERR_CONFLICT;
                        opslet_snprintf(w->gc->err_msg, sizeof(w->gc->err_msg), "%s",
                                 "remote file size smaller than resume offset");
                        ws_get_early_free(w);
                        return;
                    }
                    if (req_confirmed > 0u) {
                        if ((w->gc->has_expected_size && resp_size != w->gc->expected_size) ||
                            (w->gc->has_expected_mtime && got_mtime &&
                             w->gc->expected_mtime_ms > 0u && resp_mtime != w->gc->expected_mtime_ms)) {
                            w->gc->failed = true;
                            w->gc->invalidate_checkpoint = true;
                            w->gc->err_code = OPSLET_ERR_CONFLICT;
                            opslet_snprintf(w->gc->err_msg, sizeof(w->gc->err_msg), "%s",
                                     "remote source file modified before resume");
                            ws_get_early_free(w);
                            return;
                        }
                    }
                    w->gc->expected_size = resp_size;
                    w->gc->has_expected_size = true;
                    if (got_mtime) {
                        w->gc->expected_mtime_ms = resp_mtime;
                        w->gc->has_expected_mtime = true;
                    }

                    if (resp_seg_sz == 0u) resp_seg_sz = CLI_STREAM_SEG_BYTES;
                    if (resp_ack_iv == 0u) resp_ack_iv = 1u;
                    w->gc->segment_size = resp_seg_sz;
                    w->gc->ack_interval = resp_ack_iv;
                    w->gc->bytes_received = resp_offset;
                    w->gc->confirmed_offset = resp_offset;
                    {
                        uint32_t init_seg = (uint32_t) (resp_offset / (uint64_t) resp_seg_sz);
                        w->gc->seg_idx = init_seg;
                        w->gc->rx_seg_idx = init_seg;
                    }
                    w->gc->seg_start_offset = resp_offset;
                    w->gc->seg_bytes_received = 0u;
                    opslet_sha256_init(&w->gc->seg_sha_ctx);

                    if (w->gc->stream_id != 0u) {
                        if (w->gc->fp == NULL) {
                            w->gc->fp = open_local_tmp_file(w->local_path, w->tmp_path, w->tmp_cap,
                                                            w->err);
                            if (w->gc->fp == NULL) {
                                w->gc->failed = true;
                                w->gc->err_code = OPSLET_ERR_INTERNAL_ERROR;
                                opslet_snprintf(w->gc->err_msg, sizeof(w->gc->err_msg), "%s",
                                         w->err != NULL ? w->err->msg : "failed to create temp file");
                            }
                        } else {
                            if (pal_file_truncate(w->gc->fp, resp_offset) != 0 ||
                                pal_file_seek(w->gc->fp, resp_offset) != 0) {
                                w->gc->failed = true;
                                w->gc->invalidate_checkpoint = true;
                                w->gc->err_code = OPSLET_ERR_INTERNAL_ERROR;
                                opslet_snprintf(w->gc->err_msg, sizeof(w->gc->err_msg), "%s",
                                         "failed to rollback temp file for resume");
                            }
                        }
                    }
                    ws_get_early_replay(cli, w);
                } else {
                    ws_get_early_free(w);
                }
                return;
            }
            opslet_envelope_free(&env);
        }
        return;
    }

    if (w->got_resp && !w->resp_env.has_err && w->gc->stream_id != 0u && w->gc->fp != NULL) {
        ws_get_msg_cb(cli, wm, w->gc);
    }
}

static int file_get_ws(cli_client_t *cli, const char *remote_path, const char *local_path,
                       bool resume, bool show_progress, cli_file_result_t *out_res,
                       cli_err_t *err) {
    char sidecar_path[1280];
    bool has_sidecar = false;
    char tmp_path[1280];
    FILE *fp = NULL;
    uint64_t confirmed_offset = 0u;
    uint64_t expected_size = 0u;
    bool have_expected_size = false;
    uint64_t expected_mtime_ms = 0u;
    bool have_expected_mtime = false;
    uint64_t start_ms = pal_time_ms();
    uint64_t idle_limit_ms = (cli->timeout_ms > 0u) ? cli->timeout_ms : 30000u;
    bool invalidate_checkpoint = false;
    int consec_fails = 0;
    int ret = CLI_E_NET;

    sidecar_path[0] = '\0';
    tmp_path[0] = '\0';
    has_sidecar = make_get_sidecar_path(local_path, sidecar_path, sizeof(sidecar_path));

    if (resume && has_sidecar) {
        get_sidecar_t sc;
        if (load_get_sidecar(sidecar_path, local_path, remote_path, &sc)) {
            FILE *rfp = pal_file_open_rw_existing(sc.tmp_path);
            if (rfp != NULL) {
                uint64_t fsz = 0u;
                if (pal_file_stat_fp(rfp, &fsz, NULL) == 0 && fsz >= sc.offset &&
                    pal_file_truncate(rfp, sc.offset) == 0 &&
                    pal_file_seek(rfp, sc.offset) == 0) {
                    fp = rfp;
                    opslet_snprintf(tmp_path, sizeof(tmp_path), "%s", sc.tmp_path);
                    confirmed_offset = sc.offset;
                    expected_size = sc.size;
                    have_expected_size = true;
                    expected_mtime_ms = sc.mtime_ms;
                    have_expected_mtime = sc.has_mtime;
                } else {
                    fclose(rfp);
                }
            }
        }
    }

    while (consec_fails < CLI_STREAM_MAX_CONSEC_FAIL) {
        opslet_jbuf_t jb;
        char *init_data = NULL;
        char req_id[32];
        size_t rlen = 0u;
        char *req_str = NULL;
        ws_get_ctx_t gc;
        ws_get_init_wrap_t wrap;
        uint64_t init_deadline_ms;
        uint64_t attempt_start_offset = confirmed_offset;
        bool cb_installed = false;
        bool retry_resume = false;
        int rc;

        if (consec_fails > 0) {
            uint64_t delay_ms = 1000ULL << (consec_fails > 5 ? 5 : (consec_fails - 1));
            uint64_t wait_until;
            if (delay_ms > 30000ULL) {
                delay_ms = 30000ULL;
            }
            wait_until = pal_time_ms() + delay_ms;
            while (pal_time_ms() < wait_until) {
                if (cli_sigint_pending()) {
                    set_cli_err(err, OPSLET_ERR_TIMEOUT, "download interrupted");
                    ret = CLI_E_INTERRUPTED;
                    goto final_fail;
                }
                mg_mgr_poll(&cli->mgr, 20);
            }
        }

        rc = ws_ensure_connected(cli, cli->timeout_ms, err);
        if (rc != CLI_OK) {
            ret = rc;
            consec_fails++;
            if ((rc == CLI_E_NET || rc == CLI_E_TIMEOUT) &&
                consec_fails < CLI_STREAM_MAX_CONSEC_FAIL) {
                continue;
            }
            goto final_fail;
        }

        opslet_jbuf_init(&jb);
        (void) opslet_jbuf_append_cstr(&jb, "{\"path\":");
        (void) opslet_jbuf_append_json_cstr(&jb, remote_path);
        (void) opslet_jbuf_append_cstr(&jb, ",\"offset\":");
        (void) opslet_jbuf_append_u64(&jb, confirmed_offset);
        if (confirmed_offset > 0u && have_expected_size) {
            (void) opslet_jbuf_append_cstr(&jb, ",\"expected_size\":");
            (void) opslet_jbuf_append_u64(&jb, expected_size);
        }
        if (confirmed_offset > 0u && have_expected_mtime) {
            (void) opslet_jbuf_append_cstr(&jb, ",\"expected_mtime_ms\":");
            (void) opslet_jbuf_append_u64(&jb, expected_mtime_ms);
        }
        (void) opslet_jbuf_append_cstr(&jb, ",\"chunk_size\":65536,\"segment_size\":");
        (void) opslet_jbuf_append_u64(&jb, CLI_STREAM_SEG_BYTES);
        (void) opslet_jbuf_append_cstr(&jb, ",\"window\":");
        (void) opslet_jbuf_append_u64(&jb, CLI_STREAM_WINDOW_REQ);
        (void) opslet_jbuf_append_char(&jb, '}');
        init_data = opslet_jbuf_detach(&jb, NULL);
        if (init_data == NULL) {
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
            ret = CLI_E_PROTO;
            goto final_fail;
        }

        next_req_id(cli, req_id, sizeof(req_id));
        req_str = opslet_envelope_build_req(req_id, "file.get.init", (int64_t) pal_wall_time_ms(),
                                            init_data, &rlen);
        free(init_data);
        if (req_str == NULL) {
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
            ret = CLI_E_PROTO;
            goto final_fail;
        }

        memset(&gc, 0, sizeof(gc));
        memset(&wrap, 0, sizeof(wrap));
        gc.fp = fp;
        gc.confirmed_offset = confirmed_offset;
        gc.bytes_received = confirmed_offset;
        gc.expected_size = expected_size;
        gc.has_expected_size = have_expected_size;
        gc.expected_mtime_ms = expected_mtime_ms;
        gc.has_expected_mtime = have_expected_mtime;
        gc.segment_size = CLI_STREAM_SEG_BYTES;
        gc.ack_interval = 1u;
        gc.save_sidecar = resume && has_sidecar;
        gc.sidecar_path = sidecar_path;
        gc.remote_path = remote_path;
        gc.tmp_path = tmp_path;
        gc.show_progress = show_progress;
        gc.start_ms = start_ms;
        gc.last_prog_ms = pal_time_ms();
        gc.last_rx_ms = gc.last_prog_ms;
        init_deadline_ms = gc.last_rx_ms + idle_limit_ms;

        wrap.req_id = req_id;
        wrap.is_mqtt = (cli->proto == CLI_PROTO_MQTT);
        wrap.gc = &gc;
        wrap.local_path = local_path;
        wrap.tmp_path = tmp_path;
        wrap.tmp_cap = sizeof(tmp_path);
        wrap.err = err;

        cli->ws_msg_cb = ws_get_combined_cb;
        cli->ws_cb_ctx = &wrap;
        cli_stream_clear_closed(cli);
        cb_installed = true;

        if (ws_send_text(cli, req_str, rlen) != 0) {
            free(req_str);
            cli->ws_msg_cb = NULL;
            cli->ws_cb_ctx = NULL;
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to send file.get.init");
            ret = CLI_E_NET;
            consec_fails++;
            if (consec_fails < CLI_STREAM_MAX_CONSEC_FAIL) {
                continue;
            }
            goto final_fail;
        }
        free(req_str);

        while (!gc.failed && !(gc.eof_received && gc.eof_verified && gc.done_event &&
                               gc.confirmed_offset == gc.expected_size)) {
            uint64_t now_ms = pal_time_ms();

            if (wrap.got_resp && wrap.resp_env.has_err) {
                int ec = wrap.resp_env.err_code != 0 ? wrap.resp_env.err_code : OPSLET_ERR_INTERNAL_ERROR;
                gc.err_code = ec;
                if (ws_get_err_invalidates_checkpoint(ec)) {
                    gc.invalidate_checkpoint = true;
                }
                set_cli_err(err, ec,
                            wrap.resp_env.err_msg[0] != '\0' ? wrap.resp_env.err_msg : opslet_err_name(ec));
                ret = (ec == OPSLET_ERR_UNAUTHORIZED) ? CLI_E_AUTH : CLI_E_RPC;
                goto attempt_done;
            }
            if (wrap.got_resp && gc.stream_id == 0u) {
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "missing stream_id in file.get.init");
                ret = CLI_E_PROTO;
                goto attempt_done;
            }
            if (cli_sigint_pending()) {
                if (gc.stream_id != 0u) {
                    ws_send_file_abort(cli, gc.xfer_id, gc.stream_id, "user cancelled");
                    cli_poll_events(cli, 10);
                }
                set_cli_err(err, OPSLET_ERR_TIMEOUT, "download interrupted");
                ret = CLI_E_INTERRUPTED;
                goto attempt_done;
            }
            if (cli->proto == CLI_PROTO_MQTT && cli->mqtt_auth_reset_flag) {
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "MQTT session reset during download");
                ret = CLI_E_NET;
                retry_resume = true;
                goto attempt_done;
            }
            if (cli_stream_closed(cli)) {
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "connection closed during download");
                ret = CLI_E_NET;
                retry_resume = true;
                goto attempt_done;
            }
            if ((!wrap.got_resp && now_ms >= init_deadline_ms) ||
                (wrap.got_resp && now_ms - gc.last_rx_ms >= idle_limit_ms)) {
                if (gc.stream_id != 0u) {
                    ws_send_file_abort(cli, gc.xfer_id, gc.stream_id, "receive timeout");
                    cli_poll_events(cli, 10);
                }
                set_cli_err(err, OPSLET_ERR_TIMEOUT, "timed out receiving file chunks");
                ret = CLI_E_TIMEOUT;
                retry_resume = true;
                goto attempt_done;
            }

            /* Cumulative ACK 200ms timer fallback */
            if (gc.has_unacked_seq && now_ms >= gc.first_unacked_ms &&
                (now_ms - gc.first_unacked_ms) >= CLI_STREAM_ACK_DELAY_MS) {
                if (ws_get_flush_ack(cli, &gc, false) != 0) {
                    set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to flush file ACK");
                    ret = CLI_E_NET;
                    retry_resume = true;
                    goto attempt_done;
                }
            }

            cli_poll_events(cli, 10);
        }

        if (gc.failed || gc.fp == NULL) {
            if (gc.stream_id != 0u) {
                ws_send_file_abort(cli, gc.xfer_id, gc.stream_id,
                                   gc.err_msg[0] != '\0' ? gc.err_msg : "client error");
                cli_poll_events(cli, 10);
            }
            set_cli_err(err, gc.err_code != 0 ? gc.err_code : OPSLET_ERR_INTERNAL_ERROR,
                        gc.err_msg[0] != '\0' ? gc.err_msg : "file download failed");
            ret = (gc.err_code == OPSLET_ERR_CHECKSUM_MISMATCH) ? CLI_E_CHECKSUM : CLI_E_RPC;
            retry_resume = gc.recoverable_err;
            goto attempt_done;
        }

        if (!gc.eof_verified || gc.bytes_received != gc.expected_size ||
            gc.confirmed_offset != gc.expected_size) {
            gc.invalidate_checkpoint = true;
            set_cli_err(err, OPSLET_ERR_CHECKSUM_MISMATCH, "downloaded file size mismatch");
            ret = CLI_E_CHECKSUM;
            goto attempt_done;
        }

        fp = gc.fp;
        confirmed_offset = gc.confirmed_offset;
        expected_size = gc.expected_size;
        have_expected_size = gc.has_expected_size;
        expected_mtime_ms = gc.expected_mtime_ms;
        have_expected_mtime = gc.has_expected_mtime;
        ret = CLI_OK;

attempt_done:
        ws_get_early_free(&wrap);
        if (cb_installed) {
            cli->ws_msg_cb = NULL;
            cli->ws_cb_ctx = NULL;
        }
        if (wrap.got_resp) {
            opslet_envelope_free(&wrap.resp_env);
        }
        if (gc.fp != NULL) {
            fp = gc.fp;
        }
        if (gc.confirmed_offset > confirmed_offset) {
            confirmed_offset = gc.confirmed_offset;
        }
        if (gc.has_expected_size) {
            expected_size = gc.expected_size;
            have_expected_size = true;
        }
        if (gc.has_expected_mtime) {
            expected_mtime_ms = gc.expected_mtime_ms;
            have_expected_mtime = true;
        }

        if (ret == CLI_OK) {
            uint64_t actual_size = 0u;
            if (fflush(fp) != 0) {
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to flush downloaded file");
                ret = CLI_E_IO;
                goto final_fail;
            }
            if (pal_file_stat_fp(fp, &actual_size, NULL) != 0 || actual_size != expected_size) {
                invalidate_checkpoint = true;
                set_cli_err(err, OPSLET_ERR_CHECKSUM_MISMATCH, "downloaded file size mismatch");
                ret = CLI_E_CHECKSUM;
                goto final_fail;
            }
            fclose(fp);
            fp = NULL;
            if (pal_file_atomic_rename(tmp_path, local_path) != 0) {
                invalidate_checkpoint = true;
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to rename downloaded file into place");
                ret = CLI_E_IO;
                goto final_fail;
            }
            tmp_path[0] = '\0';
            if (has_sidecar) {
                (void) pal_file_remove(sidecar_path);
            }
            if (show_progress) {
                print_progress("Downloading:", expected_size, expected_size, start_ms, true);
            }
            out_res->size = expected_size;
            opslet_snprintf(out_res->proto_used, sizeof(out_res->proto_used), "%s",
                     cli_stream_proto_name(cli));
            return CLI_OK;
        }

        if (confirmed_offset > attempt_start_offset) {
            consec_fails = 0;
        } else {
            consec_fails++;
        }
        if (retry_resume && consec_fails < CLI_STREAM_MAX_CONSEC_FAIL) {
            OPSLET_LOGW("cli", "download interrupted, resuming fail=%d offset=%llu",
                        consec_fails, (unsigned long long) confirmed_offset);
            continue;
        }
        if (gc.invalidate_checkpoint) {
            invalidate_checkpoint = true;
        }
        goto final_fail;
    }

final_fail:
    {
        bool preserve = resume && !invalidate_checkpoint &&
                        has_sidecar && have_expected_size &&
                        confirmed_offset > 0u && confirmed_offset < expected_size;
        if (fp != NULL) {
            if (preserve) {
                (void) fflush(fp);
                if (pal_file_truncate(fp, confirmed_offset) != 0) {
                    preserve = false;
                }
            }
            fclose(fp);
            fp = NULL;
        }
        if (preserve) {
            save_get_sidecar(sidecar_path, remote_path, tmp_path, expected_size,
                             have_expected_mtime, expected_mtime_ms, confirmed_offset);
        } else {
            if (tmp_path[0] != '\0') {
                (void) pal_file_remove(tmp_path);
            }
            if (has_sidecar) {
                (void) pal_file_remove(sidecar_path);
            }
        }
    }
    return ret;
}

int cli_file_get(cli_client_t *cli, const char *remote_path, const char *local_path,
                 bool resume, bool show_progress, cli_file_result_t *out_res, cli_err_t *err) {
    int rc;
    memset(out_res, 0, sizeof(*out_res));
    OPSLET_LOGI("cli", "get starting proto=%s target=%s",
                cli_proto_name(cli->proto), cli_target_redacted(cli));

    if (cli->proto == CLI_PROTO_WS || cli->proto == CLI_PROTO_MQTT ||
        (cli->proto == CLI_PROTO_AUTO && (cli->host_is_ws || cli->http_unavailable))) {
        rc = file_get_ws(cli, remote_path, local_path, resume, show_progress, out_res, err);
        return (rc == CLI_INTERNAL_FALLBACK_HTTP) ? CLI_E_NET : rc;
    }

    rc = file_get_http(cli, remote_path, local_path, resume, show_progress, out_res, err);
    if (rc == CLI_INTERNAL_FALLBACK_WS && cli->proto == CLI_PROTO_AUTO) {
        cli->http_unavailable = true;
        rc = file_get_ws(cli, remote_path, local_path, resume, show_progress, out_res, err);
    }
    return (rc == CLI_INTERNAL_FALLBACK_WS || rc == CLI_INTERNAL_FALLBACK_HTTP) ? CLI_E_NET : rc;
}
