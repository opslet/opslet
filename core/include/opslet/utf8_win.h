/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_UTF8_WIN_H
#define OPSLET_UTF8_WIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * 1. Win32 UTF-16LE command-line tokenizer -> UTF-8 argv (no SHELL32.dll)
 * ========================================================================= */

/* Parse a NUL-terminated UTF-16LE Windows command line into a NULL-terminated
 * UTF-8 argv array following MSVC/UCRT rules. Caller owns *out_argv and must
 * release it via opslet_win_free_utf8_argv(). Returns 0 on success, -1 on error. */
int opslet_win_parse_cmdline_u16(const uint16_t *cmdline, int *out_argc, char ***out_argv);
void opslet_win_free_utf8_argv(int argc, char **argv);

/* =========================================================================
 * 2. Streaming child stdout/stderr UTF-8 validator + codepage fallback
 * ========================================================================= */

#define OPSLET_WIN_NORM_RAW_CHUNK 4096u
#define OPSLET_WIN_NORM_OUT_CAP   16384u /* >= (4096 + 3) * 3 */

typedef size_t (*opslet_cp_to_utf8_fn)(const uint8_t *src, size_t src_len,
                                       uint8_t *dst, size_t dst_cap,
                                       void *ctx);
typedef bool (*opslet_is_dbcs_lead_fn)(uint8_t b, void *ctx);

typedef struct {
    uint8_t                tail[4];
    size_t                 tail_len;
    bool                   line_is_legacy;
    bool                   is_dbcs;
    opslet_cp_to_utf8_fn   decode_legacy; /* NULL when system is already CP_UTF8 */
    opslet_is_dbcs_lead_fn is_lead_byte;  /* Optional; used only when is_dbcs == true */
    void                  *cb_ctx;
    uint8_t                out_buf[OPSLET_WIN_NORM_OUT_CAP];
    size_t                 out_pos;
    size_t                 out_len;
} opslet_win_out_norm_t;

void opslet_win_out_norm_init(opslet_win_out_norm_t *n,
                              bool is_dbcs,
                              opslet_cp_to_utf8_fn decode_legacy,
                              opslet_is_dbcs_lead_fn is_lead_byte,
                              void *cb_ctx);

/* Drain up to dst_cap ready UTF-8 bytes into dst; returns bytes copied. */
size_t opslet_win_out_norm_drain(opslet_win_out_norm_t *n, uint8_t *dst, size_t dst_cap);

/* Feed up to OPSLET_WIN_NORM_RAW_CHUNK raw bytes (caller must drain out_buf first). */
void opslet_win_out_norm_feed(opslet_win_out_norm_t *n, const uint8_t *src, size_t src_len);

/* Flush any 1..3 held trailing bytes on idle timeout or EOF (caller must drain first). */
void opslet_win_out_norm_flush_tail(opslet_win_out_norm_t *n);

/* =========================================================================
 * 3. Streaming UTF-8 -> UTF-16LE decoder (for Windows WriteConsoleW)
 * ========================================================================= */

typedef struct {
    uint8_t tail[4];
    size_t  tail_len;
} opslet_utf8_to_u16_stream_t;

void opslet_utf8_to_u16_init(opslet_utf8_to_u16_stream_t *s);

/* Decode UTF-8 bytes from src[0..src_len) into UTF-16LE code units in dst[0..dst_cap).
 * Stores the number of bytes consumed from src in *out_consumed and returns the
 * number of uint16_t code units written to dst. Incomplete trailing UTF-8 bytes
 * (1..3) are held in s->tail when src is fully consumed. Invalid bytes map to U+FFFD. */
size_t opslet_utf8_to_u16_feed(opslet_utf8_to_u16_stream_t *s,
                               const uint8_t *src, size_t src_len,
                               size_t *out_consumed,
                               uint16_t *dst, size_t dst_cap);

/* Flush any held trailing incomplete UTF-8 bytes as U+FFFD (0xFFFD). */
size_t opslet_utf8_to_u16_flush(opslet_utf8_to_u16_stream_t *s,
                                uint16_t *dst, size_t dst_cap);

#ifdef __cplusplus
}
#endif

#endif /* OPSLET_UTF8_WIN_H */
