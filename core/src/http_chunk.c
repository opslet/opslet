/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/http_chunk.h"

static void set_err_msg(const char **out_err_msg, const char *msg) {
    if (out_err_msg != NULL) {
        *out_err_msg = msg;
    }
}

void opslet_http_chunk_init(opslet_http_chunk_decoder_t *dec, bool parse_trailers) {
    if (dec == NULL) {
        return;
    }
    dec->state = OPSLET_CHUNK_SIZE;
    dec->chunk_rem = 0u;
    dec->trailer_bytes = 0u;
    dec->parse_trailers = parse_trailers;
}

/* Locate strict CRLF line ending. Rejects bare CR or bare LF to prevent
 * HTTP request/response smuggling in chunk framing. Returns 1 if found,
 * 0 if incomplete, or -1 on protocol error. */
static int find_crlf_strict(const uint8_t *buf, size_t len, size_t *out_idx) {
    size_t i;
    for (i = 0u; i < len; i++) {
        if (buf[i] == (uint8_t) '\r') {
            if (i + 1u >= len) {
                return 0; /* need more bytes to see '\n' */
            }
            if (buf[i + 1u] != (uint8_t) '\n') {
                return -1; /* bare CR */
            }
            *out_idx = i;
            return 1;
        }
        if (buf[i] == (uint8_t) '\n') {
            return -1; /* bare LF */
        }
    }
    return 0;
}

/* State machine driving RFC 9112 chunked transfer decoding across arbitrary
 * buffer splits: SIZE -> DATA -> CRLF -> SIZE ... -> 0 -> TRAILER -> DONE.
 * Stops cleanly at partial boundaries so callers can retain unconsumed tail. */
opslet_http_chunk_rc_t opslet_http_chunk_feed(opslet_http_chunk_decoder_t *dec,
                                              const uint8_t *buf, size_t len,
                                              size_t *out_consumed,
                                              opslet_http_chunk_data_fn on_data, void *ctx,
                                              const char **out_err_msg) {
    size_t pos = 0u;

    if (out_consumed != NULL) {
        *out_consumed = 0u;
    }
    set_err_msg(out_err_msg, NULL);

    if (dec == NULL || (buf == NULL && len > 0u)) {
        set_err_msg(out_err_msg, "invalid chunk decoder arguments");
        return OPSLET_CHUNK_ERR_PROTO;
    }

    while (pos < len && dec->state != OPSLET_CHUNK_DONE) {
        const uint8_t *p = buf + pos;
        size_t rem = len - pos;

        if (dec->state == OPSLET_CHUNK_SIZE) {
            size_t line_len = 0u;
            uint64_t sz = 0u;
            size_t j = 0u;
            bool has_digit = false;
            int crlf_rc = find_crlf_strict(p, rem, &line_len);

            if (crlf_rc < 0) {
                set_err_msg(out_err_msg, "invalid chunk header");
                if (out_consumed != NULL) *out_consumed = pos;
                return OPSLET_CHUNK_ERR_PROTO;
            }
            if (crlf_rc == 0) {
                if (rem > OPSLET_HTTP_CHUNK_HDR_MAX + 1u ||
                    (rem == OPSLET_HTTP_CHUNK_HDR_MAX + 1u &&
                     p[OPSLET_HTTP_CHUNK_HDR_MAX] != (uint8_t) '\r')) {
                    set_err_msg(out_err_msg, "invalid chunk header");
                    if (out_consumed != NULL) *out_consumed = pos;
                    return OPSLET_CHUNK_ERR_PROTO;
                }
                break;
            }
            if (line_len > OPSLET_HTTP_CHUNK_HDR_MAX) {
                set_err_msg(out_err_msg, "chunk header too large");
                if (out_consumed != NULL) *out_consumed = pos;
                return OPSLET_CHUNK_ERR_PROTO;
            }

            /* Parse hex chunk size (RFC 9112: hex-digits *(SP/HTAB) [;chunk-ext]) */
            while (j < line_len && p[j] != (uint8_t) ';' &&
                   p[j] != (uint8_t) ' ' && p[j] != (uint8_t) '\t') {
                int hv;
                if (p[j] >= (uint8_t) '0' && p[j] <= (uint8_t) '9') {
                    hv = (int) (p[j] - (uint8_t) '0');
                } else if (p[j] >= (uint8_t) 'a' && p[j] <= (uint8_t) 'f') {
                    hv = 10 + (int) (p[j] - (uint8_t) 'a');
                } else if (p[j] >= (uint8_t) 'A' && p[j] <= (uint8_t) 'F') {
                    hv = 10 + (int) (p[j] - (uint8_t) 'A');
                } else {
                    set_err_msg(out_err_msg, "malformed chunk size");
                    if (out_consumed != NULL) *out_consumed = pos;
                    return OPSLET_CHUNK_ERR_PROTO;
                }
                has_digit = true;
                if (sz > (UINT64_MAX >> 4)) {
                    set_err_msg(out_err_msg, "chunk size overflow");
                    if (out_consumed != NULL) *out_consumed = pos;
                    return OPSLET_CHUNK_ERR_PROTO;
                }
                sz = (sz << 4) | (uint64_t) hv;
                j++;
            }
            if (!has_digit) {
                set_err_msg(out_err_msg, "empty chunk size");
                if (out_consumed != NULL) *out_consumed = pos;
                return OPSLET_CHUNK_ERR_PROTO;
            }
            while (j < line_len && (p[j] == (uint8_t) ' ' || p[j] == (uint8_t) '\t')) {
                j++;
            }
            if (j < line_len && p[j] != (uint8_t) ';') {
                set_err_msg(out_err_msg, "malformed chunk extension");
                if (out_consumed != NULL) *out_consumed = pos;
                return OPSLET_CHUNK_ERR_PROTO;
            }

            pos += line_len + 2u;
            dec->chunk_rem = sz;
            if (sz == 0u) {
                dec->state = OPSLET_CHUNK_TRAILER;
            } else {
                dec->state = OPSLET_CHUNK_DATA;
            }
        } else if (dec->state == OPSLET_CHUNK_DATA) {
            size_t take = ((uint64_t) rem < dec->chunk_rem) ? rem : (size_t) dec->chunk_rem;
            if (take > 0u) {
                if (on_data != NULL && on_data(ctx, p, take) != 0) {
                    set_err_msg(out_err_msg, "chunk data callback error");
                    if (out_consumed != NULL) *out_consumed = pos;
                    return OPSLET_CHUNK_ERR_CB;
                }
                pos += take;
                dec->chunk_rem -= (uint64_t) take;
            }
            if (dec->chunk_rem == 0u) {
                dec->state = OPSLET_CHUNK_CRLF;
            }
        } else if (dec->state == OPSLET_CHUNK_CRLF) {
            if (rem < 2u) {
                break;
            }
            if (p[0] != (uint8_t) '\r' || p[1] != (uint8_t) '\n') {
                set_err_msg(out_err_msg, "invalid chunk terminator");
                if (out_consumed != NULL) *out_consumed = pos;
                return OPSLET_CHUNK_ERR_PROTO;
            }
            pos += 2u;
            dec->state = OPSLET_CHUNK_SIZE;
        } else if (dec->state == OPSLET_CHUNK_TRAILER) {
            size_t line_len = 0u;
            int crlf_rc = find_crlf_strict(p, rem, &line_len);
            if (crlf_rc < 0) {
                set_err_msg(out_err_msg, "invalid chunk trailer");
                if (out_consumed != NULL) *out_consumed = pos;
                return OPSLET_CHUNK_ERR_PROTO;
            }
            if (crlf_rc == 0) {
                if (dec->trailer_bytes > OPSLET_HTTP_CHUNK_TRAILER_MAX ||
                    rem > OPSLET_HTTP_CHUNK_TRAILER_MAX - dec->trailer_bytes) {
                    set_err_msg(out_err_msg, "invalid chunk trailer");
                    if (out_consumed != NULL) *out_consumed = pos;
                    return OPSLET_CHUNK_ERR_PROTO;
                }
                break;
            }
            if (dec->trailer_bytes > OPSLET_HTTP_CHUNK_TRAILER_MAX ||
                line_len > OPSLET_HTTP_CHUNK_TRAILER_MAX - dec->trailer_bytes ||
                2u > OPSLET_HTTP_CHUNK_TRAILER_MAX - dec->trailer_bytes - line_len) {
                set_err_msg(out_err_msg, "chunk trailer too large");
                if (out_consumed != NULL) *out_consumed = pos;
                return OPSLET_CHUNK_ERR_PROTO;
            }
            if (!dec->parse_trailers && line_len > 0u) {
                set_err_msg(out_err_msg, "unexpected chunk trailer");
                if (out_consumed != NULL) *out_consumed = pos;
                return OPSLET_CHUNK_ERR_PROTO;
            }
            dec->trailer_bytes += line_len + 2u;
            pos += line_len + 2u;
            if (line_len == 0u) {
                dec->state = OPSLET_CHUNK_DONE;
            }
        }
    }

    if (out_consumed != NULL) {
        *out_consumed = pos;
    }
    return (dec->state == OPSLET_CHUNK_DONE) ? OPSLET_CHUNK_DONE_RC : OPSLET_CHUNK_OK;
}
