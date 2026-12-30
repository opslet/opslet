/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_AGENT_FILE_HTTP_H
#define OPSLET_AGENT_FILE_HTTP_H

#include "opslet/mg.h"
#include "opslet/sec.h"

#include <stdbool.h>
#include <stdint.h>

/* Per-connection streaming file state managed by file_http.c */
typedef struct file_http_conn file_http_conn_t;

/* Check if URI matches /v1/file/upload/{upload_id} (for PUT segment upload) */
bool file_http_is_upload_seg_uri(struct mg_str uri, char *upload_id_out, size_t cap);

/* Called from http_server on MG_EV_HTTP_HDRS.
 * Returns true if this request is PUT /v1/file/upload/{upload_id} and file_http took ownership. */
bool file_http_try_start_put(struct mg_connection *c, struct mg_http_message *hm,
                             file_http_conn_t **slot);

/* Called from http_server on MG_EV_HTTP_MSG for unified segmented upload control routes */
void file_http_handle_upload_init(struct mg_connection *c, const char *body, size_t body_len,
                                  const opslet_sec_http_req_ctx_t *req_ctx);
void file_http_handle_upload_commit(struct mg_connection *c, const char *body, size_t body_len,
                                    const opslet_sec_http_req_ctx_t *req_ctx,
                                    const char *upload_id);
void file_http_handle_upload_abort(struct mg_connection *c,
                                   const opslet_sec_http_req_ctx_t *req_ctx,
                                   const char *upload_id);

/* Called from http_server on MG_EV_HTTP_MSG for GET /v1/file */
void file_http_start_get(struct mg_connection *c, struct mg_http_message *hm,
                         const opslet_sec_http_req_ctx_t *req_ctx,
                         file_http_conn_t **slot);

/* Called from http_server on MG_EV_READ / MG_EV_WRITE / MG_EV_POLL / MG_EV_CLOSE
 * whenever *slot != NULL. */
void file_http_handle_event(struct mg_connection *c, int ev, file_http_conn_t **slot);

/* Force-close and remove all in-progress HTTP upload temp files on shutdown */
void file_http_cleanup_conn(file_http_conn_t **slot);

/* Returns true while any GET /v1/file connection is actively pre-hashing */
bool file_http_has_prehash_pending(void);

/* Reset module-level HTTP file transfer state after mg_mgr_free() during shutdown/reload */
void file_http_reset(void);

#endif /* OPSLET_AGENT_FILE_HTTP_H */
