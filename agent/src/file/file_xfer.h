/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_AGENT_FILE_XFER_H
#define OPSLET_AGENT_FILE_XFER_H

#include "config.h"
#include "opslet/protocol.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

int      file_xfer_init(const opslet_config_t *cfg);
void     file_xfer_tick(uint64_t now_ms);
void     file_xfer_shutdown(void);
uint32_t file_xfer_active_count(void);
uint32_t file_xfer_reload_busy_count(void);
bool     file_xfer_channel_has_active(uint64_t ch_id);

/* Reserve/release count for direct HTTP GET transfers so max_xfers is shared */
bool file_xfer_http_slot_acquire(void);
void file_xfer_http_slot_release(void);
bool file_xfer_put_path_in_use(const char *final_path);

/* Shared TOCTOU-safe read helper for regular files (POSIX dirfd-pinned under root_dir) */
FILE *file_xfer_open_read_reg(const opslet_config_t *cfg, const char *final_path,
                              uint64_t *out_size, uint32_t *out_mode,
                              uint64_t *out_mtime_ms);

/* Shared TOCTOU-safe upload target handle (POSIX dirfd-pinned / Windows path-rechecked) */
typedef struct {
    FILE *fp;
    char  final_path[1024];
    char  tmp_path[1152];
#ifndef _WIN32
    int   dirfd;
    bool  dirfd_open;
    char  final_base[256];
    char  tmp_base[320];
#endif
} file_put_handle_t;

int  file_xfer_put_open(const opslet_config_t *cfg, const char *final_path,
                        const char *tag, bool overwrite,
                        file_put_handle_t *out, int *out_err_code);
int  file_xfer_put_reopen(const opslet_config_t *cfg, const char *final_path,
                          const char *tmp_name_or_path, uint64_t confirmed_offset,
                          file_put_handle_t *out, int *out_err_code);
int  file_xfer_put_publish(const opslet_config_t *cfg, file_put_handle_t *h,
                           bool has_mode, uint32_t mode, bool overwrite);
void file_xfer_put_cleanup(file_put_handle_t *h, bool remove_tmp);

/* Unified direct HTTP segmented upload session API (shares resume table + TTL GC) */
int  file_xfer_http_upload_init(const char *req_path, bool has_size, uint64_t size,
                                uint64_t mtime_ms, bool has_mode, uint32_t mode,
                                bool overwrite, uint32_t seg_size_req,
                                const char *resume_id_in,
                                char out_upload_id[33], uint64_t *out_offset,
                                uint32_t *out_seg_size,
                                char *out_err_msg, size_t err_cap);
int  file_xfer_http_upload_begin_seg(const char *upload_id, uint64_t offset,
                                     bool has_seg_len, uint64_t seg_len,
                                     file_put_handle_t *out_h,
                                     uint64_t *out_confirmed_offset,
                                     uint32_t *out_seg_size,
                                     bool *out_has_expected_size,
                                     uint64_t *out_expected_size,
                                     char *out_err_msg, size_t err_cap);
int  file_xfer_http_upload_end_seg(const char *upload_id, file_put_handle_t *h,
                                   bool success, uint64_t new_confirmed_offset);
int  file_xfer_http_upload_commit(const char *upload_id, uint64_t final_size,
                                  bool has_mtime, uint64_t final_mtime_ms,
                                  uint64_t *out_size,
                                  char *out_err_msg, size_t err_cap);
int  file_xfer_http_upload_abort(const char *upload_id);

/* Control-plane handlers */
void file_xfer_handle_put_init(uint64_t ch_id, const opslet_envelope_t *env);
void file_xfer_handle_get_init(uint64_t ch_id, const opslet_envelope_t *env);
void file_xfer_handle_seg_hash(uint64_t ch_id, const opslet_envelope_t *env);
void file_xfer_handle_seg_ack(uint64_t ch_id, const opslet_envelope_t *env);
void file_xfer_handle_abort(uint64_t ch_id, const opslet_envelope_t *env, bool send_resp);

/* Binary stream frame handlers */
void file_xfer_handle_chunk_frame(uint64_t ch_id, const opslet_frame_view_t *frame);
void file_xfer_handle_ack_frame(uint64_t ch_id, const opslet_frame_view_t *frame);

/* Channel disconnect notification */
void file_xfer_on_channel_close(uint64_t ch_id);

/* Reverse-HTTP bridge helpers (used by http_client.c) */
int  file_xfer_http_pull_write(const char *xfer_id, const void *data, size_t len);
int  file_xfer_http_pull_commit_slice(const char *xfer_id, uint64_t confirmed_offset);
int  file_xfer_http_pull_rollback_slice(const char *xfer_id, uint64_t *out_confirmed_offset);
int  file_xfer_http_pull_finish(const char *xfer_id);
void file_xfer_http_pull_suspend(const char *xfer_id);
void file_xfer_http_pull_abort(const char *xfer_id, int err_code, const char *reason);
bool file_xfer_http_pull_is_active(const char *xfer_id);

/* Pull up to max_bytes of encoded 16B+payload frames from an active reverse-HTTP GET session.
 * Emits file.seg.hash events at segment boundaries and checks mtime/size at EOF.
 * Returns number of chunks appended (>0), 0 if none pending, <0 on error. */
int  file_xfer_http_get_next_batch(uint8_t **out_buf, size_t *out_len,
                                   char *out_xfer_id, size_t xfer_id_cap,
                                   uint32_t *out_stream_id, uint32_t *out_last_seq,
                                   bool *out_eof, size_t max_bytes);
void file_xfer_http_get_batch_acked(uint32_t stream_id, uint32_t last_seq, bool eof);
void file_xfer_http_get_abort(uint32_t stream_id, const char *reason);

/* Shared helpers for sibling atomic temp files & TOCTOU-safe publish */
int  file_xfer_make_tmp_path(const char *final_path, const char *tag,
                             char *out_tmp, size_t out_cap);
FILE *file_xfer_open_tmp_file(const char *tmp_path);
int  file_xfer_atomic_publish(const char *tmp_path, const char *final_path, bool overwrite);

#endif /* OPSLET_AGENT_FILE_XFER_H */
