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
#include "opslet/log.h"
#include "opslet/pal.h"
#include "opslet/util.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CLI_HTTP_UPLOAD_SEG_BYTES    (16ULL * 1024ULL * 1024ULL)
#define CLI_STREAM_SEG_BYTES         (4u * 1024u * 1024u)
#define CLI_STREAM_WINDOW_REQ        16u
#define CLI_STREAM_MAX_INFLIGHT_SEG  2
#define CLI_HTTP_SEG_MAX_RETRIES     3
#define CLI_STREAM_MAX_CONSEC_FAIL   10
#define CLI_SIDECAR_READ_CAP         8192u
#define CLI_ERR_ACK_WAIT_MS          300ULL

/* =========================================================================
 * Lightweight sidecar resume state (.<filename>.opslet.resume.json)
 * ========================================================================= */

static bool make_put_sidecar_path(const char *local_path, char *out, size_t cap) {
    const char *slash;
    const char *base;
    size_t dir_len = 0u;
    int n;

    if (local_path == NULL || local_path[0] == '\0' || out == NULL || cap == 0u) {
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
    if (dir_len > 0u) {
        n = opslet_snprintf(out, cap, "%.*s.%s.opslet.resume.json", (int) dir_len, local_path, base);
    } else {
        n = opslet_snprintf(out, cap, ".%s.opslet.resume.json", base);
    }
    return n > 0 && (size_t) n < cap;
}

static bool is_valid_upload_id(const char *s) {
    size_t len = 0u;

    if (s == NULL || s[0] == '\0' || strcmp(s, "init") == 0) {
        return false;
    }
    for (; s[len] != '\0'; len++) {
        unsigned char ch;
        if (len >= 32u) {
            return false;
        }
        ch = (unsigned char) s[len];
        if (!((ch >= '0' && ch <= '9') ||
              (ch >= 'a' && ch <= 'z') ||
              (ch >= 'A' && ch <= 'Z') ||
              ch == '-' || ch == '_')) {
            return false;
        }
    }
    return true;
}

static bool load_put_sidecar(const char *sidecar_path, const char *remote_path,
                             uint64_t size, uint64_t mtime_ms,
                             char out_resume_id[33]) {
    FILE *fp;
    char *buf;
    size_t n;
    int extra;
    char sc_remote[1024];
    char sc_rid[33];
    uint64_t sc_size = 0u;
    uint64_t sc_mtime = 0u;

    out_resume_id[0] = '\0';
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
    sc_rid[0] = '\0';
    if (opslet_json_get_str(buf, n, "remote_path", sc_remote, sizeof(sc_remote)) != OPSLET_OK ||
        opslet_json_get_str(buf, n, "resume_id", sc_rid, sizeof(sc_rid)) != OPSLET_OK ||
        opslet_json_get_u64(buf, n, "size", &sc_size) != OPSLET_OK ||
        opslet_json_get_u64(buf, n, "mtime_ms", &sc_mtime) != OPSLET_OK) {
        free(buf);
        return false;
    }
    free(buf);
    if (!is_valid_upload_id(sc_rid) || strcmp(sc_remote, remote_path) != 0 ||
        sc_size != size || sc_mtime != mtime_ms) {
        return false;
    }
    opslet_snprintf(out_resume_id, 33u, "%s", sc_rid);
    return true;
}

static void save_put_sidecar(const char *sidecar_path, const char *resume_id,
                             const char *remote_path, uint64_t size,
                             uint64_t mtime_ms, uint64_t offset) {
    opslet_jbuf_t jb;
    char *json;
    size_t jlen = 0u;
    char tmp_sc[1408];
    uint8_t rnd[4] = {0};
    char rhex[9];
    char tag[32];
    FILE *fp;

    if (sidecar_path == NULL || sidecar_path[0] == '\0' ||
        resume_id == NULL || resume_id[0] == '\0') {
        return;
    }
    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"resume_id\":");
    (void) opslet_jbuf_append_json_cstr(&jb, resume_id);
    (void) opslet_jbuf_append_cstr(&jb, ",\"remote_path\":");
    (void) opslet_jbuf_append_json_cstr(&jb, remote_path);
    (void) opslet_jbuf_append_cstr(&jb, ",\"size\":");
    (void) opslet_jbuf_append_u64(&jb, size);
    (void) opslet_jbuf_append_cstr(&jb, ",\"mtime_ms\":");
    (void) opslet_jbuf_append_u64(&jb, mtime_ms);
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

static int hash_file_range(FILE *fp, uint64_t offset, uint64_t len,
                           uint8_t *io_buf, size_t io_cap,
                           opslet_chacha20_ctx_t *chacha, char out_sha[65]) {
    opslet_sha256_t sha;
    uint64_t rem = len;

    if (len == 0u) {
        memcpy(out_sha, OPSLET_SEC_EMPTY_SHA256_HEX, 65u);
        return 0;
    }
    if (pal_file_seek(fp, offset) != 0) {
        return -1;
    }
    opslet_sha256_init(&sha);
    while (rem > 0u) {
        size_t want = (rem < (uint64_t) io_cap) ? (size_t) rem : io_cap;
        size_t nread = fread(io_buf, 1, want, fp);
        if (nread != want) {
            return -1;
        }
        if (chacha != NULL && opslet_chacha20_update(chacha, io_buf, io_buf, nread) != 0) {
            return -1;
        }
        opslet_sha256_update(&sha, io_buf, nread);
        rem -= (uint64_t) nread;
    }
    opslet_sha256_final_hex(&sha, out_sha);
    return 0;
}

static bool verify_source_unchanged(FILE *fp, uint64_t expected_size, uint64_t expected_mtime_ms) {
    uint64_t cur_size = 0u;
    uint64_t cur_mtime_ms = 0u;
    if (pal_file_stat_fp(fp, &cur_size, &cur_mtime_ms) != 0) {
        return false;
    }
    if (cur_size != expected_size) {
        return false;
    }
    if (expected_mtime_ms > 0u && cur_mtime_ms != expected_mtime_ms) {
        return false;
    }
    return true;
}

/* =========================================================================
 * File PUT: Direct HTTP segmented upload (init / PUT seg / commit / DELETE)
 * ========================================================================= */

typedef struct {
    cli_client_t *cli;
    const char   *url;
    const char   *seg_sha;
    char          preset_req_nonce[33];
    char          req_nonce[33];
    bool          crypto_active;
    opslet_chacha20_ctx_t chacha;
    FILE         *fp;
    uint8_t      *io_buf;
    size_t        io_cap;
    uint64_t      seg_len;
    uint64_t      bytes_sent;
    uint64_t      progress_base;
    uint64_t      progress_total;
    bool          show_progress;
    uint64_t      start_ms;
    uint64_t      last_prog_ms;
    uint64_t      last_active_ms;

    bool   hdrs_sent;
    bool   done;
    bool   conn_closed;
    bool   resp_sig_ok;
    bool   clock_calibrated;
    int    http_status;
    char  *resp_body;
    size_t resp_len;
    char   net_err[128];
} http_put_seg_ctx_t;

static void http_put_seg_pump(struct mg_connection *c, http_put_seg_ctx_t *ctx) {
    while (!ctx->done && ctx->hdrs_sent && ctx->bytes_sent < ctx->seg_len &&
           c->send.len < CLI_HTTP_SEND_HIGH_WATER) {
        size_t space = CLI_HTTP_SEND_HIGH_WATER - c->send.len;
        size_t want = (space < ctx->io_cap) ? space : ctx->io_cap;
        uint64_t rem = ctx->seg_len - ctx->bytes_sent;
        size_t nread;

        if ((uint64_t) want > rem) {
            want = (size_t) rem;
        }
        nread = fread(ctx->io_buf, 1, want, ctx->fp);
        if (nread == 0u) {
            opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s", "local file read error");
            c->is_closing = 1;
            ctx->done = true;
            return;
        }
        if (ctx->crypto_active &&
            opslet_chacha20_update(&ctx->chacha, ctx->io_buf, ctx->io_buf, nread) != 0) {
            opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s", "segment encryption error");
            c->is_closing = 1;
            ctx->done = true;
            return;
        }
        if (!mg_send(c, ctx->io_buf, nread)) {
            opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s", "network send error");
            c->is_closing = 1;
            ctx->done = true;
            return;
        }
        ctx->bytes_sent += (uint64_t) nread;
        ctx->last_active_ms = pal_time_ms();
        if (ctx->show_progress && (ctx->last_active_ms - ctx->last_prog_ms >= 100ULL)) {
            print_progress("Uploading:", ctx->progress_base + ctx->bytes_sent,
                           ctx->progress_total, ctx->start_ms, false);
            ctx->last_prog_ms = ctx->last_active_ms;
        }
    }
}

static void http_put_seg_ev_handler(struct mg_connection *c, int ev, void *ev_data) {
    http_put_seg_ctx_t *ctx = (http_put_seg_ctx_t *) c->fn_data;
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
        if (!cli_http_build_auth_headers(ctx->cli, "PUT", ctx->url, ctx->seg_sha,
                                         ctx->crypto_active ? ctx->preset_req_nonce : NULL,
                                         ctx->req_nonce, auth_hdrs, sizeof(auth_hdrs))) {
            opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s", "failed to sign HTTP PUT request");
            ctx->done = true;
            c->is_closing = 1;
            return;
        }
        mg_printf(c,
                  "PUT %s HTTP/1.1\r\n"
                  "Host: %.*s\r\n"
                  "%s"
                  "Content-Type: application/octet-stream\r\n"
                  "Content-Length: %llu\r\n"
                  "Connection: close\r\n\r\n",
                  uri, (int) host.len, host.buf, auth_hdrs,
                  (unsigned long long) ctx->seg_len);
        ctx->hdrs_sent = true;
        if (!c->is_tls_hs) {
            http_put_seg_pump(c, ctx);
        }
    } else if (ev == MG_EV_WRITE || ev == MG_EV_POLL) {
        if (ev == MG_EV_WRITE) {
            ctx->last_active_ms = pal_time_ms();
        }
        if (ctx->hdrs_sent && !c->is_connecting && !c->is_resolving &&
            !c->is_tls_hs && !c->is_closing) {
            http_put_seg_pump(c, ctx);
        }
    } else if (ev == MG_EV_HTTP_MSG) {
        struct mg_http_message *hm = (struct mg_http_message *) ev_data;
        char resp_nonce[33];
        if (ctx->done) {
            return;
        }
        free(ctx->resp_body);
        ctx->resp_body = NULL;
        ctx->resp_len = 0u;
        ctx->http_status = mg_http_status(hm);
        ctx->resp_sig_ok = cli_http_verify_resp(ctx->cli, hm, "PUT", ctx->url,
                                                ctx->req_nonce, true, NULL, resp_nonce,
                                                &ctx->clock_calibrated);
        if (ctx->resp_sig_ok && ctx->cli->encrypt) {
            if (cli_http_decrypt_resp_body(ctx->cli, ctx->req_nonce, resp_nonce,
                                           hm->body.buf, hm->body.len, &ctx->resp_body)) {
                ctx->resp_len = hm->body.len;
            } else {
                ctx->resp_sig_ok = false;
            }
        } else {
            ctx->resp_body = (char *) malloc(hm->body.len + 1u);
            if (ctx->resp_body != NULL) {
                if (hm->body.len > 0u) {
                    memcpy(ctx->resp_body, hm->body.buf, hm->body.len);
                }
                ctx->resp_body[hm->body.len] = '\0';
                ctx->resp_len = hm->body.len;
            }
        }
        ctx->done = true;
        c->is_closing = 1;
    } else if (ev == MG_EV_ERROR) {
        if (ev_data != NULL) {
            opslet_snprintf(ctx->net_err, sizeof(ctx->net_err), "%s", (const char *) ev_data);
        }
    } else if (ev == MG_EV_CLOSE) {
        ctx->conn_closed = true;
        ctx->done = true;
        c->fn_data = NULL;
    }
}

static void http_upload_abort_best_effort(cli_client_t *cli, const char *upload_id) {
    char url[1024];
    int url_n;
    int st = 0;
    char *body = NULL;
    size_t blen = 0u;
    cli_err_t tmp_err;

    if (!is_valid_upload_id(upload_id)) {
        return;
    }
    memset(&tmp_err, 0, sizeof(tmp_err));
    url_n = opslet_snprintf(url, sizeof(url), "%s/v1/file/upload/%s", cli->http_base, upload_id);
    if (url_n < 0 || (size_t) url_n >= sizeof(url)) {
        return;
    }
    (void) http_do_simple(cli, "DELETE", url, NULL, NULL, 0u, 5000u, false,
                          &st, &body, &blen, &tmp_err);
    free(body);
}

static int file_put_http(cli_client_t *cli, FILE *fp, const char *local_path,
                         const char *remote_path, uint64_t file_size, uint64_t file_mtime_ms,
                         bool has_mode, uint32_t mode, bool overwrite, bool resume,
                         bool show_progress, cli_file_result_t *out_res, cli_err_t *err) {
    char sidecar_path[1280];
    bool has_sidecar = false;
    char saved_resume_id[33];
    char upload_id[33];
    uint64_t offset = 0u;
    uint32_t seg_size = (uint32_t) CLI_HTTP_UPLOAD_SEG_BYTES;
    uint64_t idle_limit_ms = (cli->timeout_ms > 0u) ? cli->timeout_ms : 30000u;
    uint64_t start_ms = pal_time_ms();
    uint64_t last_prog_ms = start_ms;
    uint8_t *io_buf = NULL;
    int status = 0;
    char *resp_body = NULL;
    size_t resp_len = 0u;
    int rc;

    sidecar_path[0] = '\0';
    saved_resume_id[0] = '\0';
    upload_id[0] = '\0';
    has_sidecar = make_put_sidecar_path(local_path, sidecar_path, sizeof(sidecar_path));
    if (resume && has_sidecar) {
        (void) load_put_sidecar(sidecar_path, remote_path, file_size, file_mtime_ms,
                                saved_resume_id);
    }

    /* Step 1: POST /v1/file/upload/init (with stale sidecar fallback) */
    for (;;) {
        opslet_jbuf_t jb;
        char *req_body;
        size_t req_len = 0u;
        char init_url[1024];

        opslet_jbuf_init(&jb);
        (void) opslet_jbuf_append_cstr(&jb, "{\"path\":");
        (void) opslet_jbuf_append_json_cstr(&jb, remote_path);
        (void) opslet_jbuf_append_cstr(&jb, ",\"size\":");
        (void) opslet_jbuf_append_u64(&jb, file_size);
        (void) opslet_jbuf_append_cstr(&jb, ",\"mtime_ms\":");
        (void) opslet_jbuf_append_u64(&jb, file_mtime_ms);
        if (has_mode) {
            (void) opslet_jbuf_append_cstr(&jb, ",\"mode\":");
            (void) opslet_jbuf_append_u64(&jb, mode);
        }
        (void) opslet_jbuf_append_cstr(&jb, ",\"overwrite\":");
        (void) opslet_jbuf_append_bool(&jb, overwrite);
        (void) opslet_jbuf_append_cstr(&jb, ",\"segment_size\":");
        (void) opslet_jbuf_append_u64(&jb, CLI_HTTP_UPLOAD_SEG_BYTES);
        if (saved_resume_id[0] != '\0') {
            (void) opslet_jbuf_append_cstr(&jb, ",\"resume_id\":");
            (void) opslet_jbuf_append_json_cstr(&jb, saved_resume_id);
        }
        (void) opslet_jbuf_append_char(&jb, '}');
        req_body = opslet_jbuf_detach(&jb, &req_len);
        if (req_body == NULL) {
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
            return CLI_E_PROTO;
        }

        {
            int url_n = opslet_snprintf(init_url, sizeof(init_url), "%s/v1/file/upload/init",
                                 cli->http_base);
            if (url_n < 0 || (size_t) url_n >= sizeof(init_url)) {
                free(req_body);
                set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "request URL too long");
                return CLI_E_PROTO;
            }
        }
        rc = http_do_simple(cli, "POST", init_url, "application/json", req_body, req_len,
                            cli->timeout_ms, true, &status, &resp_body, &resp_len, err);
        free(req_body);
        if (rc != CLI_OK) {
            free(resp_body);
            return rc;
        }
        if (status == 426) {
            free(resp_body);
            set_cli_err(err, OPSLET_ERR_NOT_SUPPORTED, "HTTP PUT requires WebSocket upgrade (426)");
            return CLI_INTERNAL_FALLBACK_WS;
        }
        if (status == 401) {
            free(resp_body);
            set_cli_err(err, OPSLET_ERR_UNAUTHORIZED, "unauthorized (HTTP 401; check token and encrypt mode)");
            return CLI_E_AUTH;
        }
        if (status == 409 && saved_resume_id[0] != '\0') {
            /* Stale/expired sidecar resume session: remove sidecar and restart from offset 0 */
            free(resp_body);
            resp_body = NULL;
            if (has_sidecar) {
                (void) pal_file_remove(sidecar_path);
            }
            saved_resume_id[0] = '\0';
            continue;
        }
        if (status != 200 || resp_body == NULL) {
            int code = OPSLET_ERR_INTERNAL_ERROR;
            char msg[256];
            opslet_snprintf(msg, sizeof(msg), "HTTP upload init failed (status %d)", status);
            if (resp_body != NULL && resp_len > 0u) {
                parse_http_file_err(resp_body, resp_len, &code, msg, sizeof(msg));
            }
            free(resp_body);
            set_cli_err(err, code, msg);
            return CLI_E_RPC;
        }

        if (opslet_json_get_str(resp_body, resp_len, "upload_id",
                                upload_id, sizeof(upload_id)) != OPSLET_OK ||
            upload_id[0] == '\0') {
            free(resp_body);
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "missing upload_id in init response");
            return CLI_E_PROTO;
        }
        if (!is_valid_upload_id(upload_id)) {
            free(resp_body);
            set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "invalid upload_id in init response");
            return CLI_E_PROTO;
        }
        (void) opslet_json_get_u64(resp_body, resp_len, "offset", &offset);
        (void) opslet_json_get_u32(resp_body, resp_len, "segment_size", &seg_size);
        free(resp_body);
        resp_body = NULL;
        if (offset > file_size) {
            set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "invalid resume offset from server");
            return CLI_E_PROTO;
        }
        if (seg_size == 0u) {
            seg_size = (uint32_t) CLI_HTTP_UPLOAD_SEG_BYTES;
        }
        cli->http_confirmed = true;
        if (resume && has_sidecar) {
            save_put_sidecar(sidecar_path, upload_id, remote_path, file_size, file_mtime_ms, offset);
        }
        break;
    }

    io_buf = (uint8_t *) malloc(CLI_FILE_IO_CHUNK);
    if (io_buf == NULL) {
        if (!resume) {
            http_upload_abort_best_effort(cli, upload_id);
        }
        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
        return CLI_E_IO;
    }

    /* Step 2: PUT /v1/file/upload/{upload_id}?offset=<u64> loop */
    while (offset < file_size) {
        uint64_t seg_len = file_size - offset;
        char seg_sha[65];
        char seg_url[1024];
        char connect_url[1024];
        int attempt = 0;
        bool skew_retried = false;
        bool seg_ok = false;

        if (seg_len > (uint64_t) seg_size) {
            seg_len = (uint64_t) seg_size;
        }
        if (!cli->encrypt) {
            if (hash_file_range(fp, offset, seg_len, io_buf, CLI_FILE_IO_CHUNK, NULL, seg_sha) != 0) {
                free(io_buf);
                if (!resume) {
                    http_upload_abort_best_effort(cli, upload_id);
                }
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to read local file segment");
                return CLI_E_IO;
            }
        }

        {
            int url_n = opslet_snprintf(seg_url, sizeof(seg_url), "%s/v1/file/upload/%s?offset=%llu",
                                 cli->http_base, upload_id, (unsigned long long) offset);
            if (url_n < 0 || (size_t) url_n >= sizeof(seg_url)) {
                free(io_buf);
                if (!resume) {
                    http_upload_abort_best_effort(cli, upload_id);
                }
                set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "request URL too long");
                return CLI_E_PROTO;
            }
        }

        while (attempt < CLI_HTTP_SEG_MAX_RETRIES) {
            http_put_seg_ctx_t ctx;
            struct mg_connection *c;
            int rrc;

            if (attempt > 0) {
                uint64_t wait_until = pal_time_ms() + (500ULL << (attempt - 1));
                while (pal_time_ms() < wait_until) {
                    if (cli_sigint_pending()) {
                        free(io_buf);
                        if (!resume) {
                            http_upload_abort_best_effort(cli, upload_id);
                        }
                        set_cli_err(err, OPSLET_ERR_TIMEOUT, "upload interrupted");
                        return CLI_E_INTERRUPTED;
                    }
                    mg_mgr_poll(&cli->mgr, 20);
                }
            }

            rrc = cli_ensure_host_resolved(cli, (uint32_t) idle_limit_ms, true, err);
            if (rrc != CLI_OK) {
                attempt++;
                if (attempt < CLI_HTTP_SEG_MAX_RETRIES) {
                    continue;
                }
                free(io_buf);
                if (!resume) {
                    http_upload_abort_best_effort(cli, upload_id);
                }
                return rrc;
            }
            if (cli_build_connect_http_url(cli, seg_url, connect_url, sizeof(connect_url)) != 0) {
                free(io_buf);
                if (!resume) {
                    http_upload_abort_best_effort(cli, upload_id);
                }
                set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "request URL too long");
                return CLI_E_PROTO;
            }
            if (pal_file_seek(fp, offset) != 0) {
                free(io_buf);
                if (!resume) {
                    http_upload_abort_best_effort(cli, upload_id);
                }
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to seek local file");
                return CLI_E_IO;
            }

            memset(&ctx, 0, sizeof(ctx));
            ctx.cli = cli;
            ctx.url = seg_url;
            ctx.seg_sha = seg_sha;
            ctx.fp = fp;
            ctx.io_buf = io_buf;
            ctx.io_cap = CLI_FILE_IO_CHUNK;
            ctx.seg_len = seg_len;
            ctx.progress_base = offset;
            ctx.progress_total = file_size;
            ctx.show_progress = show_progress;
            ctx.start_ms = start_ms;
            ctx.last_prog_ms = last_prog_ms;
            ctx.last_active_ms = pal_time_ms();

            if (cli->encrypt) {
                uint8_t key[OPSLET_SEC_KEY_SIZE];
                uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE];
                opslet_chacha20_ctx_t hash_chacha;

                if (opslet_sec_gen_nonce_hex(ctx.preset_req_nonce) != 0 ||
                    opslet_sec_http_derive_req_key(
                        cli->token, strlen(cli->token), "", 0u,
                        ctx.preset_req_nonce, key, nonce) != 0) {
                    free(io_buf);
                    if (!resume) {
                        http_upload_abort_best_effort(cli, upload_id);
                    }
                    set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to derive segment encryption key");
                    return CLI_E_PROTO;
                }
                opslet_chacha20_init(&hash_chacha, key, nonce, 0u);
                if (hash_file_range(fp, offset, seg_len, io_buf, CLI_FILE_IO_CHUNK,
                                    &hash_chacha, seg_sha) != 0) {
                    opslet_chacha20_wipe(&hash_chacha);
                    opslet_sec_wipe(key, sizeof(key));
                    opslet_sec_wipe(nonce, sizeof(nonce));
                    free(io_buf);
                    if (!resume) {
                        http_upload_abort_best_effort(cli, upload_id);
                    }
                    set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to hash encrypted file segment");
                    return CLI_E_IO;
                }
                opslet_chacha20_wipe(&hash_chacha);
                if (pal_file_seek(fp, offset) != 0) {
                    opslet_sec_wipe(key, sizeof(key));
                    opslet_sec_wipe(nonce, sizeof(nonce));
                    free(io_buf);
                    if (!resume) {
                        http_upload_abort_best_effort(cli, upload_id);
                    }
                    set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to seek local file");
                    return CLI_E_IO;
                }
                opslet_chacha20_init(&ctx.chacha, key, nonce, 0u);
                opslet_sec_wipe(key, sizeof(key));
                opslet_sec_wipe(nonce, sizeof(nonce));
                ctx.crypto_active = true;
            }

            c = mg_http_connect(&cli->mgr, connect_url, http_put_seg_ev_handler, &ctx);
            if (c == NULL) {
                opslet_chacha20_wipe(&ctx.chacha);
                cli_invalidate_host_resolved(cli);
                attempt++;
                if (attempt < CLI_HTTP_SEG_MAX_RETRIES) {
                    continue;
                }
                free(io_buf);
                if (!resume) {
                    http_upload_abort_best_effort(cli, upload_id);
                }
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to connect for HTTP segment PUT");
                return CLI_E_NET;
            }

            while (!ctx.done) {
                if (cli_sigint_pending()) {
                    http_detach_conn(cli, c, ctx.conn_closed);
                    opslet_chacha20_wipe(&ctx.chacha);
                    free(ctx.resp_body);
                    free(io_buf);
                    if (!resume) {
                        http_upload_abort_best_effort(cli, upload_id);
                    }
                    set_cli_err(err, OPSLET_ERR_TIMEOUT, "upload interrupted");
                    return CLI_E_INTERRUPTED;
                }
                if (pal_time_ms() - ctx.last_active_ms >= idle_limit_ms) {
                    if (!ctx.conn_closed && (c->is_connecting || c->is_resolving || c->is_tls_hs)) {
                        cli_invalidate_host_resolved(cli);
                    }
                    free(ctx.resp_body);
                    ctx.resp_body = NULL;
                    ctx.http_status = 0;
                    opslet_snprintf(ctx.net_err, sizeof(ctx.net_err), "%s", "HTTP segment upload timed out");
                    break;
                }
                mg_mgr_poll(&cli->mgr, 10);
            }
            http_detach_conn(cli, c, ctx.conn_closed);
            opslet_chacha20_wipe(&ctx.chacha);
            last_prog_ms = ctx.last_prog_ms;

            if (ctx.http_status == 401 && ctx.resp_sig_ok && ctx.clock_calibrated && !skew_retried) {
                skew_retried = true;
                free(ctx.resp_body);
                continue;
            }
            if (ctx.http_status == 401) {
                free(ctx.resp_body);
                free(io_buf);
                if (!resume) {
                    http_upload_abort_best_effort(cli, upload_id);
                }
                set_cli_err(err, OPSLET_ERR_UNAUTHORIZED, "unauthorized (HTTP 401; check token and encrypt mode)");
                return CLI_E_AUTH;
            }
            if (ctx.http_status != 0 && !ctx.resp_sig_ok) {
                free(ctx.resp_body);
                free(io_buf);
                if (!resume) {
                    http_upload_abort_best_effort(cli, upload_id);
                }
                set_cli_err(err, OPSLET_ERR_UNAUTHORIZED, "invalid HTTP PUT response signature");
                return CLI_E_AUTH;
            }
            if (ctx.http_status == 200 && ctx.bytes_sent == seg_len) {
                uint64_t new_off = offset + seg_len;
                if (ctx.resp_body != NULL && ctx.resp_len > 0u) {
                    (void) opslet_json_get_u64(ctx.resp_body, ctx.resp_len, "offset", &new_off);
                }
                free(ctx.resp_body);
                if (new_off != offset + seg_len) {
                    free(io_buf);
                    if (!resume) {
                        http_upload_abort_best_effort(cli, upload_id);
                    }
                    set_cli_err(err, OPSLET_ERR_CHECKSUM_MISMATCH, "unexpected upload offset in 200 response");
                    return CLI_E_PROTO;
                }
                offset = new_off;
                if (resume && has_sidecar) {
                    save_put_sidecar(sidecar_path, upload_id, remote_path,
                                     file_size, file_mtime_ms, offset);
                }
                seg_ok = true;
                break;
            }
            if (ctx.http_status == 409 && ctx.resp_body != NULL && ctx.resp_len > 0u) {
                uint64_t srv_off = 0u;
                if (opslet_json_get_u64(ctx.resp_body, ctx.resp_len, "offset", &srv_off) == OPSLET_OK &&
                    srv_off > offset && srv_off <= file_size) {
                    free(ctx.resp_body);
                    offset = srv_off;
                    if (resume && has_sidecar) {
                        save_put_sidecar(sidecar_path, upload_id, remote_path,
                                         file_size, file_mtime_ms, offset);
                    }
                    seg_ok = true;
                    break;
                }
                /* 409 with offset <= current (e.g. http_seg_busy): bounded retry with backoff */
                if (attempt + 1 < CLI_HTTP_SEG_MAX_RETRIES) {
                    free(ctx.resp_body);
                    attempt++;
                    continue;
                }
            }

            if ((ctx.http_status == 0 || ctx.http_status == 422 ||
                 ctx.http_status == 408 || ctx.http_status == 429 ||
                 ctx.http_status >= 500) &&
                attempt + 1 < CLI_HTTP_SEG_MAX_RETRIES) {
                if (ctx.http_status == 0) {
                    cli_invalidate_host_resolved(cli);
                }
                free(ctx.resp_body);
                attempt++;
                continue;
            }

            {
                int code = (ctx.http_status == 422) ? OPSLET_ERR_CHECKSUM_MISMATCH
                                                    : OPSLET_ERR_INTERNAL_ERROR;
                char msg[256];
                opslet_snprintf(msg, sizeof(msg), "HTTP segment PUT failed (status %d)", ctx.http_status);
                if (ctx.resp_body != NULL && ctx.resp_len > 0u) {
                    parse_http_file_err(ctx.resp_body, ctx.resp_len, &code, msg, sizeof(msg));
                } else if (ctx.net_err[0] != '\0') {
                    opslet_snprintf(msg, sizeof(msg), "%s", ctx.net_err);
                }
                free(ctx.resp_body);
                free(io_buf);
                if (!resume) {
                    http_upload_abort_best_effort(cli, upload_id);
                }
                set_cli_err(err, code, msg);
                if (ctx.http_status == 0) {
                    return CLI_E_NET;
                }
                if (code == OPSLET_ERR_CHECKSUM_MISMATCH || ctx.http_status == 422) {
                    return CLI_E_CHECKSUM;
                }
                return CLI_E_RPC;
            }
        }
        if (!seg_ok) {
            free(io_buf);
            if (!resume) {
                http_upload_abort_best_effort(cli, upload_id);
            }
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "HTTP segment upload failed");
            return CLI_E_NET;
        }
    }
    free(io_buf);
    io_buf = NULL;

    /* Step 3: Verify local file unchanged at EOF before commit */
    if (!verify_source_unchanged(fp, file_size, file_mtime_ms)) {
        http_upload_abort_best_effort(cli, upload_id);
        if (has_sidecar) {
            (void) pal_file_remove(sidecar_path);
        }
        set_cli_err(err, OPSLET_ERR_CONFLICT, "local source file modified during upload");
        return CLI_E_IO;
    }

    /* Step 4: POST /v1/file/upload/{upload_id}/commit */
    {
        char commit_url[1024];
        char commit_body[160];
        int url_n = opslet_snprintf(commit_url, sizeof(commit_url), "%s/v1/file/upload/%s/commit",
                             cli->http_base, upload_id);
        if (url_n < 0 || (size_t) url_n >= sizeof(commit_url)) {
            if (!resume) {
                http_upload_abort_best_effort(cli, upload_id);
            }
            set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "request URL too long");
            return CLI_E_PROTO;
        }
        opslet_snprintf(commit_body, sizeof(commit_body),
                 "{\"size\":%llu,\"mtime_ms\":%llu}",
                 (unsigned long long) file_size, (unsigned long long) file_mtime_ms);
        rc = http_do_simple(cli, "POST", commit_url, "application/json",
                            commit_body, strlen(commit_body),
                            cli->timeout_ms, true, &status, &resp_body, &resp_len, err);
        if (rc != CLI_OK) {
            free(resp_body);
            if (!resume) {
                http_upload_abort_best_effort(cli, upload_id);
            }
            return rc;
        }
        if (status == 401) {
            free(resp_body);
            if (!resume) {
                http_upload_abort_best_effort(cli, upload_id);
            }
            set_cli_err(err, OPSLET_ERR_UNAUTHORIZED, "unauthorized (HTTP 401; check token and encrypt mode)");
            return CLI_E_AUTH;
        }
        if (status != 200) {
            int code = OPSLET_ERR_INTERNAL_ERROR;
            char msg[256];
            opslet_snprintf(msg, sizeof(msg), "HTTP upload commit failed (status %d)", status);
            if (resp_body != NULL && resp_len > 0u) {
                parse_http_file_err(resp_body, resp_len, &code, msg, sizeof(msg));
            }
            free(resp_body);
            if (!resume) {
                http_upload_abort_best_effort(cli, upload_id);
            }
            if (has_sidecar && (status == 404 || status == 409 || status == 422)) {
                (void) pal_file_remove(sidecar_path);
            }
            set_cli_err(err, code, msg);
            return CLI_E_RPC;
        }
        free(resp_body);
    }

    if (has_sidecar) {
        (void) pal_file_remove(sidecar_path);
    }
    if (show_progress) {
        print_progress("Uploading:", file_size, file_size, start_ms, true);
    }

    out_res->size = file_size;
    opslet_snprintf(out_res->proto_used, sizeof(out_res->proto_used), "%s", "http");
    return CLI_OK;
}

/* =========================================================================
 * File PUT: WS / MQTT streaming with per-segment SHA-256 & auto-resume
 * ========================================================================= */

typedef struct {
    char        xfer_id[64];
    char        resume_id[33];
    uint32_t    stream_id;
    int64_t     last_acked_seq;
    int64_t     last_acked_seg_idx;
    uint64_t    confirmed_offset;
    uint64_t    done_size;
    bool        done;
    bool        failed;
    bool        abort_rx;
    bool        err_ack_rx;
    uint64_t    err_ack_ms;
    int         err_code;
    char        err_msg[128];
    uint64_t    last_rx_ms;
    bool        save_sidecar;
    const char *sidecar_path;
    const char *remote_path;
    uint64_t    file_size;
    uint64_t    file_mtime_ms;
} ws_put_ctx_t;

static void ws_put_msg_cb(cli_client_t *cli, const struct mg_ws_message *wm, void *ctx) {
    ws_put_ctx_t *pc = (ws_put_ctx_t *) ctx;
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
        if (frame.hdr.stream_id != pc->stream_id) {
            return;
        }
        if (frame.hdr.kind == (uint8_t) OPSLET_KIND_FILE_ACK) {
            pc->last_rx_ms = pal_time_ms();
            if ((frame.hdr.flags & OPSLET_FLAG_ERR) != 0u) {
                /* Wait briefly for file.abort to supply exact error code/reason */
                if (!pc->abort_rx && !pc->err_ack_rx) {
                    pc->err_ack_rx = true;
                    pc->err_ack_ms = pc->last_rx_ms;
                }
            } else if ((int64_t) frame.hdr.seq > pc->last_acked_seq) {
                pc->last_acked_seq = (int64_t) frame.hdr.seq;
            }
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

            if ((pc->xfer_id[0] != '\0' && strcmp(ev_xid, pc->xfer_id) == 0) ||
                ev_sid == pc->stream_id) {
                pc->last_rx_ms = pal_time_ms();
                if (strcmp(env.op, "file.seg.ack") == 0) {
                    uint32_t sidx = 0u;
                    uint64_t coff = 0u;
                    if (opslet_json_get_u32(env.raw_data_json, env.raw_data_len,
                                            "seg_idx", &sidx) == OPSLET_OK &&
                        (int64_t) sidx > pc->last_acked_seg_idx) {
                        pc->last_acked_seg_idx = (int64_t) sidx;
                    }
                    if (opslet_json_get_u64(env.raw_data_json, env.raw_data_len,
                                            "confirmed_offset", &coff) == OPSLET_OK &&
                        coff > pc->confirmed_offset) {
                        pc->confirmed_offset = coff;
                        if (pc->save_sidecar) {
                            save_put_sidecar(pc->sidecar_path, pc->resume_id, pc->remote_path,
                                             pc->file_size, pc->file_mtime_ms, pc->confirmed_offset);
                        }
                    }
                } else if (strcmp(env.op, "file.done") == 0) {
                    (void) opslet_json_get_u64(env.raw_data_json, env.raw_data_len,
                                               "size", &pc->done_size);
                    pc->done = true;
                } else if (strcmp(env.op, "file.abort") == 0) {
                    int ec = OPSLET_ERR_INTERNAL_ERROR;
                    (void) opslet_json_get_int(env.raw_data_json, env.raw_data_len, "code", &ec);
                    if (opslet_json_get_str(env.raw_data_json, env.raw_data_len, "reason",
                                            pc->err_msg, sizeof(pc->err_msg)) != OPSLET_OK) {
                        opslet_snprintf(pc->err_msg, sizeof(pc->err_msg), "%s", "remote aborted transfer");
                    }
                    pc->err_code = ec;
                    pc->abort_rx = true;
                    pc->err_ack_rx = false;
                    pc->failed = true;
                }
            }
        }
        opslet_envelope_free(&env);
    }
}

static void ws_send_file_abort_ex(cli_client_t *cli, const char *xfer_id,
                                  const char *resume_id, uint32_t stream_id,
                                  const char *reason) {
    opslet_jbuf_t jb;
    char *data;
    char ev_id[32];
    size_t len = 0u;
    char *msg;

    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"xfer_id\":");
    (void) opslet_jbuf_append_json_cstr(&jb, xfer_id != NULL ? xfer_id : "");
    if (resume_id != NULL && resume_id[0] != '\0') {
        (void) opslet_jbuf_append_cstr(&jb, ",\"resume_id\":");
        (void) opslet_jbuf_append_json_cstr(&jb, resume_id);
    }
    (void) opslet_jbuf_append_cstr(&jb, ",\"stream_id\":");
    (void) opslet_jbuf_append_u64(&jb, stream_id);
    (void) opslet_jbuf_append_cstr(&jb, ",\"reason\":");
    (void) opslet_jbuf_append_json_cstr(&jb, reason != NULL ? reason : "aborted");
    (void) opslet_jbuf_append_char(&jb, '}');

    data = opslet_jbuf_detach(&jb, NULL);
    if (data == NULL) {
        return;
    }
    next_req_id(cli, ev_id, sizeof(ev_id));
    msg = opslet_envelope_build_event(ev_id, "file.abort", (int64_t) pal_wall_time_ms(), data, &len);
    free(data);
    if (msg != NULL) {
        (void) ws_send_text(cli, msg, len);
        free(msg);
    }
}

void ws_send_file_abort(cli_client_t *cli, const char *xfer_id, uint32_t stream_id,
                        const char *reason) {
    ws_send_file_abort_ex(cli, xfer_id, NULL, stream_id, reason);
}

static int ws_send_file_seg_hash(cli_client_t *cli, const char *xfer_id, uint32_t stream_id,
                                 uint32_t seg_idx, uint64_t offset, uint64_t len,
                                 const char sha_hex[65], bool eof) {
    opslet_jbuf_t jb;
    char *data;
    char ev_id[32];
    size_t mlen = 0u;
    char *msg;
    int rc;

    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"xfer_id\":");
    (void) opslet_jbuf_append_json_cstr(&jb, xfer_id);
    (void) opslet_jbuf_append_cstr(&jb, ",\"stream_id\":");
    (void) opslet_jbuf_append_u64(&jb, stream_id);
    (void) opslet_jbuf_append_cstr(&jb, ",\"seg_idx\":");
    (void) opslet_jbuf_append_u64(&jb, seg_idx);
    (void) opslet_jbuf_append_cstr(&jb, ",\"offset\":");
    (void) opslet_jbuf_append_u64(&jb, offset);
    (void) opslet_jbuf_append_cstr(&jb, ",\"len\":");
    (void) opslet_jbuf_append_u64(&jb, len);
    (void) opslet_jbuf_append_cstr(&jb, ",\"sha256\":");
    (void) opslet_jbuf_append_json_cstr(&jb, sha_hex);
    (void) opslet_jbuf_append_cstr(&jb, ",\"eof\":");
    (void) opslet_jbuf_append_bool(&jb, eof);
    (void) opslet_jbuf_append_char(&jb, '}');

    data = opslet_jbuf_detach(&jb, NULL);
    if (data == NULL) {
        return -1;
    }
    next_req_id(cli, ev_id, sizeof(ev_id));
    msg = opslet_envelope_build_event(ev_id, "file.seg.hash", (int64_t) pal_wall_time_ms(),
                                      data, &mlen);
    free(data);
    if (msg == NULL) {
        return -1;
    }
    rc = ws_send_text(cli, msg, mlen);
    free(msg);
    return rc;
}

static int file_put_ws(cli_client_t *cli, FILE *fp, const char *local_path,
                       const char *remote_path, uint64_t file_size, uint64_t file_mtime_ms,
                       bool has_mode, uint32_t mode, bool overwrite, bool resume,
                       bool show_progress, cli_file_result_t *out_res, cli_err_t *err) {
    char sidecar_path[1280];
    bool has_sidecar = false;
    char resume_id[33];
    uint64_t start_ms = pal_time_ms();
    uint64_t last_prog_ms = start_ms;
    uint64_t idle_limit_ms = (cli->timeout_ms > 0u) ? cli->timeout_ms : 30000u;
    bool loaded_from_sidecar = false;
    int consec_fails = 0;
    int ret = CLI_E_NET;

    sidecar_path[0] = '\0';
    resume_id[0] = '\0';
    has_sidecar = make_put_sidecar_path(local_path, sidecar_path, sizeof(sidecar_path));
    if (resume && has_sidecar) {
        loaded_from_sidecar = load_put_sidecar(sidecar_path, remote_path,
                                               file_size, file_mtime_ms, resume_id);
    }

    while (consec_fails < CLI_STREAM_MAX_CONSEC_FAIL) {
        opslet_jbuf_t jb;
        char *init_data;
        opslet_envelope_t resp;
        ws_put_ctx_t pc;
        uint32_t chunk_size = CLI_FILE_IO_CHUNK;
        uint32_t segment_size = CLI_STREAM_SEG_BYTES;
        uint32_t window = CLI_STREAM_WINDOW_REQ;
        uint64_t start_offset = 0u;
        uint8_t *io_buf = NULL;
        bool cb_installed = false;
        uint32_t next_seq = 0u;
        uint64_t bytes_sent = 0u;
        uint32_t seg_idx = 0u;
        uint64_t seg_start = 0u;
        uint64_t seg_bytes = 0u;
        opslet_sha256_t seg_sha;
        bool eof_sent = false;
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
                    set_cli_err(err, OPSLET_ERR_TIMEOUT, "upload interrupted");
                    return CLI_E_INTERRUPTED;
                }
                mg_mgr_poll(&cli->mgr, 20);
            }
        }

        opslet_jbuf_init(&jb);
        (void) opslet_jbuf_append_cstr(&jb, "{\"path\":");
        (void) opslet_jbuf_append_json_cstr(&jb, remote_path);
        (void) opslet_jbuf_append_cstr(&jb, ",\"size\":");
        (void) opslet_jbuf_append_u64(&jb, file_size);
        (void) opslet_jbuf_append_cstr(&jb, ",\"mtime_ms\":");
        (void) opslet_jbuf_append_u64(&jb, file_mtime_ms);
        if (has_mode) {
            (void) opslet_jbuf_append_cstr(&jb, ",\"mode\":");
            (void) opslet_jbuf_append_u64(&jb, mode);
        }
        (void) opslet_jbuf_append_cstr(&jb, ",\"chunk_size\":65536,\"segment_size\":");
        (void) opslet_jbuf_append_u64(&jb, CLI_STREAM_SEG_BYTES);
        (void) opslet_jbuf_append_cstr(&jb, ",\"window\":");
        (void) opslet_jbuf_append_u64(&jb, CLI_STREAM_WINDOW_REQ);
        (void) opslet_jbuf_append_cstr(&jb, ",\"overwrite\":");
        (void) opslet_jbuf_append_bool(&jb, overwrite);
        if (resume_id[0] != '\0') {
            (void) opslet_jbuf_append_cstr(&jb, ",\"resume_id\":");
            (void) opslet_jbuf_append_json_cstr(&jb, resume_id);
        }
        (void) opslet_jbuf_append_char(&jb, '}');

        init_data = opslet_jbuf_detach(&jb, NULL);
        if (init_data == NULL) {
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
            return CLI_E_PROTO;
        }

        rc = ws_rpc_call(cli, "file.put.init", init_data, cli->timeout_ms, true, &resp, err);
        free(init_data);
        if (rc != CLI_OK) {
            if (rc == CLI_E_RPC && err != NULL && err->code == OPSLET_ERR_CONFLICT &&
                loaded_from_sidecar && resume_id[0] != '\0') {
                /* Stale sidecar resume_id: drop sidecar and start fresh */
                if (has_sidecar) {
                    (void) pal_file_remove(sidecar_path);
                }
                resume_id[0] = '\0';
                loaded_from_sidecar = false;
                continue;
            }
            if ((rc == CLI_E_NET || rc == CLI_E_TIMEOUT) &&
                consec_fails + 1 < CLI_STREAM_MAX_CONSEC_FAIL) {
                consec_fails++;
                continue;
            }
            return rc;
        }
        loaded_from_sidecar = false;

        memset(&pc, 0, sizeof(pc));
        pc.last_acked_seq = -1;
        pc.save_sidecar = resume && has_sidecar;
        pc.sidecar_path = sidecar_path;
        pc.remote_path = remote_path;
        pc.file_size = file_size;
        pc.file_mtime_ms = file_mtime_ms;
        if (resp.raw_data_json != NULL) {
            (void) opslet_json_get_str(resp.raw_data_json, resp.raw_data_len, "xfer_id",
                                       pc.xfer_id, sizeof(pc.xfer_id));
            (void) opslet_json_get_str(resp.raw_data_json, resp.raw_data_len, "resume_id",
                                       pc.resume_id, sizeof(pc.resume_id));
            (void) opslet_json_get_u32(resp.raw_data_json, resp.raw_data_len, "stream_id",
                                       &pc.stream_id);
            (void) opslet_json_get_u64(resp.raw_data_json, resp.raw_data_len, "offset",
                                       &start_offset);
            (void) opslet_json_get_u32(resp.raw_data_json, resp.raw_data_len, "chunk_size",
                                       &chunk_size);
            (void) opslet_json_get_u32(resp.raw_data_json, resp.raw_data_len, "segment_size",
                                       &segment_size);
            (void) opslet_json_get_u32(resp.raw_data_json, resp.raw_data_len, "window", &window);
        }
        opslet_envelope_free(&resp);

        if (pc.stream_id == 0u) {
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "missing stream_id in file.put.init response");
            return CLI_E_PROTO;
        }
        if (pc.resume_id[0] != '\0') {
            opslet_snprintf(resume_id, sizeof(resume_id), "%s", pc.resume_id);
        }
        if (chunk_size == 0u || chunk_size > OPSLET_MAX_FRAME_PAYLOAD) {
            chunk_size = CLI_FILE_IO_CHUNK;
        }
        if (segment_size == 0u) {
            segment_size = CLI_STREAM_SEG_BYTES;
        }
        if (window == 0u) {
            window = 4u;
        }
        if (start_offset > file_size) {
            ws_send_file_abort_ex(cli, pc.xfer_id, resume_id, pc.stream_id, "invalid resume offset");
            cli_poll_events(cli, 10);
            set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "server returned resume offset beyond file size");
            return CLI_E_PROTO;
        }
        if (pc.save_sidecar && resume_id[0] != '\0') {
            save_put_sidecar(sidecar_path, resume_id, remote_path,
                             file_size, file_mtime_ms, start_offset);
        }
        if (pal_file_seek(fp, start_offset) != 0) {
            ws_send_file_abort_ex(cli, pc.xfer_id, resume_id, pc.stream_id, "local seek failed");
            cli_poll_events(cli, 10);
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to seek local file");
            return CLI_E_IO;
        }

        io_buf = (uint8_t *) malloc(chunk_size);
        if (io_buf == NULL) {
            ws_send_file_abort_ex(cli, pc.xfer_id, resume_id, pc.stream_id, "out of memory");
            cli_poll_events(cli, 10);
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "out of memory");
            return CLI_E_IO;
        }

        pc.confirmed_offset = start_offset;
        pc.last_rx_ms = pal_time_ms();
        bytes_sent = start_offset;
        seg_idx = (uint32_t) (start_offset / (uint64_t) segment_size);
        pc.last_acked_seg_idx = (int64_t) seg_idx - 1;
        seg_start = start_offset;
        seg_bytes = 0u;
        opslet_sha256_init(&seg_sha);

        cli->ws_msg_cb = ws_put_msg_cb;
        cli->ws_cb_ctx = &pc;
        cli_stream_clear_closed(cli);
        cb_installed = true;

        while (!pc.done && !pc.failed) {
            uint64_t now_ms = pal_time_ms();

            if (pc.err_ack_rx && now_ms >= pc.err_ack_ms &&
                (now_ms - pc.err_ack_ms) >= CLI_ERR_ACK_WAIT_MS) {
                pc.failed = true;
                pc.err_code = OPSLET_ERR_INTERNAL_ERROR;
                opslet_snprintf(pc.err_msg, sizeof(pc.err_msg), "%s", "remote aborted file upload");
                break;
            }
            if (cli_sigint_pending()) {
                if (!resume) {
                    ws_send_file_abort_ex(cli, pc.xfer_id, resume_id, pc.stream_id, "user cancelled");
                    cli_poll_events(cli, 10);
                }
                set_cli_err(err, OPSLET_ERR_TIMEOUT, "upload interrupted");
                ret = CLI_E_INTERRUPTED;
                goto attempt_cleanup;
            }
            if (cli->proto == CLI_PROTO_MQTT && cli->mqtt_auth_reset_flag) {
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "MQTT session reset during file upload");
                ret = CLI_E_NET;
                retry_resume = true;
                goto attempt_cleanup;
            }
            if (cli_stream_closed(cli)) {
                set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "connection closed during file upload");
                ret = CLI_E_NET;
                retry_resume = true;
                goto attempt_cleanup;
            }
            if (now_ms - pc.last_rx_ms >= idle_limit_ms) {
                /* Force transport disconnect so agent suspends the stalled active slot */
                if (cli->proto == CLI_PROTO_MQTT) {
                    mqtt_abort_connection(cli);
                } else if (cli->ws_conn != NULL) {
                    cli->ws_conn->is_closing = 1;
                    cli_poll_events(cli, 10);
                }
                set_cli_err(err, OPSLET_ERR_TIMEOUT, "timed out waiting for file ACK");
                ret = CLI_E_TIMEOUT;
                retry_resume = true;
                goto attempt_cleanup;
            }

            while (!eof_sent && !pc.err_ack_rx &&
                   ((int64_t) next_seq - pc.last_acked_seq) <= (int64_t) window &&
                   ((int64_t) seg_idx - pc.last_acked_seg_idx) <= CLI_STREAM_MAX_INFLIGHT_SEG &&
                   cli_send_buf_len(cli) < CLI_WS_SEND_HIGH_WATER) {
                size_t nread = 0u;
                bool is_eof = false;
                opslet_frame_hdr_t hdr;

                if (file_size > 0u && bytes_sent < file_size) {
                    uint64_t rem_file = file_size - bytes_sent;
                    uint64_t rem_seg = (uint64_t) segment_size - seg_bytes;
                    uint64_t want64 = (uint64_t) chunk_size;
                    if (want64 > rem_file) want64 = rem_file;
                    if (want64 > rem_seg) want64 = rem_seg;
                    nread = fread(io_buf, 1, (size_t) want64, fp);
                    if (ferror(fp) || (nread == 0u && bytes_sent < file_size)) {
                        ws_send_file_abort_ex(cli, pc.xfer_id, resume_id, pc.stream_id, "local read error");
                        cli_poll_events(cli, 10);
                        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "local file read error");
                        ret = CLI_E_IO;
                        goto attempt_cleanup;
                    }
                    opslet_sha256_update(&seg_sha, io_buf, nread);
                    bytes_sent += (uint64_t) nread;
                    seg_bytes += (uint64_t) nread;
                    if (bytes_sent >= file_size) {
                        is_eof = true;
                    }
                } else {
                    is_eof = true;
                }

                if (is_eof && !verify_source_unchanged(fp, file_size, file_mtime_ms)) {
                    ws_send_file_abort_ex(cli, pc.xfer_id, resume_id, pc.stream_id, "source file modified");
                    cli_poll_events(cli, 10);
                    if (has_sidecar) {
                        (void) pal_file_remove(sidecar_path);
                    }
                    set_cli_err(err, OPSLET_ERR_CONFLICT, "local source file modified during upload");
                    ret = CLI_E_IO;
                    goto attempt_cleanup;
                }

                hdr.ver = OPSLET_PROTO_VER;
                hdr.flags = is_eof ? OPSLET_FLAG_EOF : 0u;
                hdr.kind = (uint8_t) OPSLET_KIND_FILE_CHUNK;
                hdr.stream_id = pc.stream_id;
                hdr.seq = next_seq;
                hdr.len = (uint32_t) nread;

                if (ws_send_binary_frame(cli, &hdr, nread > 0u ? io_buf : NULL) != 0) {
                    set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to send file chunk");
                    ret = CLI_E_NET;
                    retry_resume = true;
                    goto attempt_cleanup;
                }
                next_seq++;

                if (seg_bytes >= (uint64_t) segment_size || is_eof) {
                    char seg_hex[65];
                    opslet_sha256_final_hex(&seg_sha, seg_hex);
                    if (ws_send_file_seg_hash(cli, pc.xfer_id, pc.stream_id, seg_idx,
                                              seg_start, seg_bytes, seg_hex, is_eof) != 0) {
                        set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, "failed to send segment hash");
                        ret = CLI_E_NET;
                        retry_resume = true;
                        goto attempt_cleanup;
                    }
                    if (!is_eof) {
                        seg_idx++;
                        seg_start = bytes_sent;
                        seg_bytes = 0u;
                        opslet_sha256_init(&seg_sha);
                    }
                }

                if (is_eof) {
                    eof_sent = true;
                }
                if (show_progress && (pal_time_ms() - last_prog_ms >= 100ULL)) {
                    print_progress("Uploading:", bytes_sent, file_size, start_ms, false);
                    last_prog_ms = pal_time_ms();
                }
            }

            cli_poll_events(cli, 10);
        }

        if (pc.failed) {
            bool transient_bad_req =
                (pc.err_code == OPSLET_ERR_BAD_REQUEST &&
                 (strstr(pc.err_msg, "out-of-order") != NULL ||
                  strstr(pc.err_msg, "segment") != NULL));
            set_cli_err(err, pc.err_code != 0 ? pc.err_code : OPSLET_ERR_INTERNAL_ERROR,
                        pc.err_msg[0] != '\0' ? pc.err_msg : "file upload failed");
            if (pc.err_code == OPSLET_ERR_CHECKSUM_MISMATCH) {
                ret = CLI_E_CHECKSUM;
                retry_resume = true;
            } else if (transient_bad_req || (!pc.abort_rx && pc.err_ack_rx)) {
                ret = CLI_E_NET;
                retry_resume = true;
            } else {
                ret = CLI_E_RPC;
            }
            goto attempt_cleanup;
        }

        if (pc.done_size != file_size) {
            set_cli_err(err, OPSLET_ERR_CHECKSUM_MISMATCH, "remote file size mismatch in file.done");
            ret = CLI_E_CHECKSUM;
            goto attempt_cleanup;
        }

        if (has_sidecar) {
            (void) pal_file_remove(sidecar_path);
        }
        if (show_progress) {
            print_progress("Uploading:", file_size, file_size, start_ms, true);
        }
        out_res->size = file_size;
        opslet_snprintf(out_res->proto_used, sizeof(out_res->proto_used), "%s",
                 cli_stream_proto_name(cli));
        ret = CLI_OK;

attempt_cleanup:
        if (cb_installed) {
            cli->ws_msg_cb = NULL;
            cli->ws_cb_ctx = NULL;
        }
        free(io_buf);

        if (ret == CLI_OK) {
            return CLI_OK;
        }
        if (pc.confirmed_offset > start_offset) {
            consec_fails = 0;
        } else {
            consec_fails++;
        }
        if (retry_resume && resume_id[0] != '\0' && consec_fails < CLI_STREAM_MAX_CONSEC_FAIL) {
            OPSLET_LOGW("cli", "upload interrupted, resuming fail=%d resume_id=%s",
                        consec_fails, resume_id);
            continue;
        }
        if (!resume && resume_id[0] != '\0' && !cli_stream_closed(cli)) {
            ws_send_file_abort_ex(cli, pc.xfer_id, resume_id, pc.stream_id, "upload terminated");
            cli_poll_events(cli, 10);
        }
        return ret;
    }

    return ret;
}

int cli_file_put(cli_client_t *cli, const char *local_path, const char *remote_path,
                 bool has_mode, uint32_t mode, bool overwrite, bool resume, bool show_progress,
                 cli_file_result_t *out_res, cli_err_t *err) {
    FILE *fp;
    uint64_t file_size = 0u;
    uint64_t file_mtime_ms = 0u;
    int rc;

    memset(out_res, 0, sizeof(*out_res));
    fp = pal_file_open_read_reg_ex(local_path, true, &file_size, NULL, &file_mtime_ms);
    if (fp == NULL) {
        char msg[256];
        if (errno == EISDIR || errno == EINVAL) {
            set_cli_err(err, OPSLET_ERR_BAD_REQUEST, "local path is not a regular file");
        } else if (errno == ENOENT || errno == ENOTDIR) {
            opslet_snprintf(msg, sizeof(msg), "cannot open local file '%s': %s", local_path, strerror(errno));
            set_cli_err(err, OPSLET_ERR_NOT_FOUND, msg);
        } else {
            opslet_snprintf(msg, sizeof(msg), "cannot open local file '%s': %s", local_path, strerror(errno));
            set_cli_err(err, OPSLET_ERR_INTERNAL_ERROR, msg);
        }
        return CLI_E_IO;
    }

    OPSLET_LOGI("cli", "put starting proto=%s size=%llu target=%s",
                cli_proto_name(cli->proto), (unsigned long long) file_size,
                cli_target_redacted(cli));

    if (cli->proto == CLI_PROTO_WS || cli->proto == CLI_PROTO_MQTT ||
        (cli->proto == CLI_PROTO_AUTO && (cli->host_is_ws || cli->http_unavailable))) {
        rc = file_put_ws(cli, fp, local_path, remote_path, file_size, file_mtime_ms,
                         has_mode, mode, overwrite, resume, show_progress, out_res, err);
        fclose(fp);
        return (rc == CLI_INTERNAL_FALLBACK_HTTP) ? CLI_E_NET : rc;
    }

    rc = file_put_http(cli, fp, local_path, remote_path, file_size, file_mtime_ms,
                       has_mode, mode, overwrite, resume, show_progress, out_res, err);
    if (rc == CLI_INTERNAL_FALLBACK_WS && cli->proto == CLI_PROTO_AUTO) {
        cli->http_unavailable = true;
        rc = file_put_ws(cli, fp, local_path, remote_path, file_size, file_mtime_ms,
                         has_mode, mode, overwrite, resume, show_progress, out_res, err);
    }
    fclose(fp);
    return (rc == CLI_INTERNAL_FALLBACK_WS || rc == CLI_INTERNAL_FALLBACK_HTTP) ? CLI_E_NET : rc;
}
