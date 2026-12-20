/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_HTTP_CHUNK_H
#define OPSLET_HTTP_CHUNK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OPSLET_HTTP_CHUNK_HDR_MAX     1024u
#define OPSLET_HTTP_CHUNK_TRAILER_MAX 4096u

typedef enum {
    OPSLET_CHUNK_SIZE    = 0,
    OPSLET_CHUNK_DATA    = 1,
    OPSLET_CHUNK_CRLF    = 2,
    OPSLET_CHUNK_TRAILER = 3,
    OPSLET_CHUNK_DONE    = 4,
} opslet_http_chunk_state_t;

typedef enum {
    OPSLET_CHUNK_OK        = 0,  /* Consumed available tokens; awaiting more input */
    OPSLET_CHUNK_DONE_RC   = 1,  /* Final 0-size chunk (and optional trailer) finished */
    OPSLET_CHUNK_ERR_PROTO = -1, /* Malformed HTTP chunked framing */
    OPSLET_CHUNK_ERR_CB    = -2, /* Caller data callback returned non-zero */
} opslet_http_chunk_rc_t;

typedef struct {
    opslet_http_chunk_state_t state;
    uint64_t                  chunk_rem;
    size_t                    trailer_bytes;
    bool                      parse_trailers;
} opslet_http_chunk_decoder_t;

/* Callback invoked for decoded chunk payload bytes; return 0 to continue or non-zero to abort */
typedef int (*opslet_http_chunk_data_fn)(void *ctx, const uint8_t *data, size_t len);

/* Initialize a streaming HTTP/1.1 chunked body decoder */
void opslet_http_chunk_init(opslet_http_chunk_decoder_t *dec, bool parse_trailers);

/* Feed buffered bytes into the chunked decoder without mutating the caller's buffer.
 * Sets *out_consumed to the number of prefix bytes consumed from buf. */
opslet_http_chunk_rc_t opslet_http_chunk_feed(opslet_http_chunk_decoder_t *dec,
                                              const uint8_t *buf, size_t len,
                                              size_t *out_consumed,
                                              opslet_http_chunk_data_fn on_data, void *ctx,
                                              const char **out_err_msg);

#ifdef __cplusplus
}
#endif

#endif /* OPSLET_HTTP_CHUNK_H */
