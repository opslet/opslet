/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/utf8_win.h"

#include "opslet/sec.h"

#include <stdlib.h>
#include <string.h>

/* =========================================================================
 * 1. Win32 UTF-16LE command-line tokenizer -> UTF-8 argv
 * ========================================================================= */

typedef struct {
    uint16_t *data;
    size_t    len;
    size_t    cap;
} u16_buf_t;

static int u16_buf_push(u16_buf_t *b, uint16_t ch) {
    if (b->len + 1u > b->cap) {
        size_t ncap = (b->cap == 0u) ? 64u : (b->cap * 2u);
        uint16_t *nb;
        if (ncap < b->len + 1u) {
            return -1;
        }
        nb = (uint16_t *) realloc(b->data, ncap * sizeof(uint16_t));
        if (nb == NULL) {
            return -1;
        }
        b->data = nb;
        b->cap = ncap;
    }
    b->data[b->len++] = ch;
    return 0;
}

static int u16_buf_push_n(u16_buf_t *b, uint16_t ch, size_t count) {
    size_t i;
    for (i = 0u; i < count; i++) {
        if (u16_buf_push(b, ch) != 0) {
            return -1;
        }
    }
    return 0;
}

static char *u16_slice_to_utf8_alloc(const uint16_t *src, size_t len) {
    /* Worst case: each UTF-16 code unit expands to 3 UTF-8 bytes (+ NUL). */
    size_t cap;
    char *out;
    size_t i = 0u;
    size_t pos = 0u;

    if (len > ((size_t) -1 - 1u) / 3u) {
        return NULL;
    }
    cap = len * 3u + 1u;
    out = (char *) malloc(cap);
    if (out == NULL) {
        return NULL;
    }

    while (i < len) {
        uint32_t cp = (uint32_t) src[i++];
        if (cp >= 0xD800u && cp <= 0xDBFFu) {
            if (i < len && src[i] >= 0xDC00u && src[i] <= 0xDFFFu) {
                uint32_t lo = (uint32_t) src[i++];
                cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
            } else {
                cp = 0xFFFDu;
            }
        } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
            cp = 0xFFFDu;
        }

        if (cp < 0x80u) {
            out[pos++] = (char) cp;
        } else if (cp < 0x800u) {
            out[pos++] = (char) (0xC0u | (cp >> 6));
            out[pos++] = (char) (0x80u | (cp & 0x3Fu));
        } else if (cp < 0x10000u) {
            out[pos++] = (char) (0xE0u | (cp >> 12));
            out[pos++] = (char) (0x80u | ((cp >> 6) & 0x3Fu));
            out[pos++] = (char) (0x80u | (cp & 0x3Fu));
        } else {
            out[pos++] = (char) (0xF0u | (cp >> 18));
            out[pos++] = (char) (0x80u | ((cp >> 12) & 0x3Fu));
            out[pos++] = (char) (0x80u | ((cp >> 6) & 0x3Fu));
            out[pos++] = (char) (0x80u | (cp & 0x3Fu));
        }
    }
    out[pos] = '\0';
    return out;
}

static int argv_push_u16_token(char ***argv_ptr, int *argc_ptr, size_t *cap_ptr,
                               u16_buf_t *tok) {
    char *u8;
    if ((size_t) (*argc_ptr) + 2u > *cap_ptr) {
        size_t ncap = (*cap_ptr == 0u) ? 16u : (*cap_ptr * 2u);
        char **na = (char **) realloc(*argv_ptr, ncap * sizeof(char *));
        if (na == NULL) {
            return -1;
        }
        *argv_ptr = na;
        *cap_ptr = ncap;
    }
    u8 = u16_slice_to_utf8_alloc(tok->data, tok->len);
    if (tok->data != NULL && tok->len > 0u) {
        opslet_sec_wipe(tok->data, tok->len * sizeof(uint16_t));
    }
    tok->len = 0u;
    if (u8 == NULL) {
        return -1;
    }
    (*argv_ptr)[*argc_ptr] = u8;
    (*argc_ptr)++;
    (*argv_ptr)[*argc_ptr] = NULL;
    return 0;
}

int opslet_win_parse_cmdline_u16(const uint16_t *cmdline, int *out_argc, char ***out_argv) {
    const uint16_t *p = cmdline;
    char **argv = NULL;
    int argc = 0;
    size_t cap = 0u;
    u16_buf_t tok;

    if (out_argc == NULL || out_argv == NULL) {
        return -1;
    }
    *out_argc = 0;
    *out_argv = NULL;

    memset(&tok, 0, sizeof(tok));
    if (p == NULL) {
        argv = (char **) calloc(1u, sizeof(char *));
        if (argv == NULL) {
            return -1;
        }
        *out_argc = 0;
        *out_argv = argv;
        return 0;
    }

    while (*p == (uint16_t) ' ' || *p == (uint16_t) '\t') {
        p++;
    }
    if (*p == 0u) {
        argv = (char **) calloc(1u, sizeof(char *));
        if (argv == NULL) {
            return -1;
        }
        *out_argc = 0;
        *out_argv = argv;
        return 0;
    }

    /* argv[0]: program name (quotes toggle without backslash escaping) */
    {
        bool in_quotes = false;
        while (*p != 0u) {
            if (*p == (uint16_t) '"') {
                in_quotes = !in_quotes;
                p++;
                continue;
            }
            if (!in_quotes && (*p == (uint16_t) ' ' || *p == (uint16_t) '\t')) {
                break;
            }
            if (u16_buf_push(&tok, *p++) != 0) {
                goto fail;
            }
        }
        if (argv_push_u16_token(&argv, &argc, &cap, &tok) != 0) {
            goto fail;
        }
    }

    /* argv[1..]: standard MSVC/UCRT backslash + quote rules */
    for (;;) {
        bool in_quotes = false;
        while (*p == (uint16_t) ' ' || *p == (uint16_t) '\t') {
            p++;
        }
        if (*p == 0u) {
            break;
        }
        while (*p != 0u) {
            size_t bs = 0u;
            while (*p == (uint16_t) '\\') {
                bs++;
                p++;
            }
            if (*p == (uint16_t) '"') {
                if (u16_buf_push_n(&tok, (uint16_t) '\\', bs / 2u) != 0) {
                    goto fail;
                }
                if ((bs & 1u) != 0u) {
                    if (u16_buf_push(&tok, (uint16_t) '"') != 0) {
                        goto fail;
                    }
                    p++;
                } else if (in_quotes && p[1] == (uint16_t) '"') {
                    if (u16_buf_push(&tok, (uint16_t) '"') != 0) {
                        goto fail;
                    }
                    p += 2;
                } else {
                    in_quotes = !in_quotes;
                    p++;
                }
                continue;
            }
            if (bs > 0u) {
                if (u16_buf_push_n(&tok, (uint16_t) '\\', bs) != 0) {
                    goto fail;
                }
            }
            if (*p == 0u || (!in_quotes && (*p == (uint16_t) ' ' || *p == (uint16_t) '\t'))) {
                break;
            }
            if (u16_buf_push(&tok, *p++) != 0) {
                goto fail;
            }
        }
        if (argv_push_u16_token(&argv, &argc, &cap, &tok) != 0) {
            goto fail;
        }
    }

    if (tok.data != NULL) {
        opslet_sec_wipe(tok.data, tok.cap * sizeof(uint16_t));
        free(tok.data);
    }
    *out_argc = argc;
    *out_argv = argv;
    return 0;

fail:
    if (tok.data != NULL) {
        opslet_sec_wipe(tok.data, tok.cap * sizeof(uint16_t));
        free(tok.data);
    }
    opslet_win_free_utf8_argv(argc, argv);
    return -1;
}

void opslet_win_free_utf8_argv(int argc, char **argv) {
    int i;
    if (argv == NULL) {
        return;
    }
    for (i = 0; i < argc; i++) {
        if (argv[i] != NULL) {
            opslet_sec_wipe(argv[i], strlen(argv[i]));
            free(argv[i]);
            argv[i] = NULL;
        }
    }
    free(argv);
}

/* =========================================================================
 * 2. Streaming child stdout/stderr UTF-8 validator + codepage fallback
 * ========================================================================= */

static void utf8_scan_stream(const uint8_t *p, size_t len,
                             size_t *out_valid_len,
                             size_t *out_incomplete_len,
                             bool *out_has_invalid) {
    size_t i = 0u;
    *out_valid_len = 0u;
    *out_incomplete_len = 0u;
    *out_has_invalid = false;

    while (i < len) {
        uint8_t b0 = p[i];
        if (b0 < 0x80u) {
            i += 1u;
            continue;
        }
        if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1u == len) {
                *out_valid_len = i;
                *out_incomplete_len = 1u;
                return;
            }
            if ((p[i + 1u] & 0xC0u) == 0x80u) {
                i += 2u;
                continue;
            }
            *out_has_invalid = true;
            return;
        }
        if (b0 >= 0xE0u && b0 <= 0xEFu) {
            uint8_t b1;
            if (i + 1u == len) {
                *out_valid_len = i;
                *out_incomplete_len = 1u;
                return;
            }
            b1 = p[i + 1u];
            if ((b1 & 0xC0u) != 0x80u ||
                (b0 == 0xE0u && b1 < 0xA0u) ||
                (b0 == 0xEDu && b1 > 0x9Fu)) {
                *out_has_invalid = true;
                return;
            }
            if (i + 2u == len) {
                *out_valid_len = i;
                *out_incomplete_len = 2u;
                return;
            }
            if ((p[i + 2u] & 0xC0u) != 0x80u) {
                *out_has_invalid = true;
                return;
            }
            i += 3u;
            continue;
        }
        if (b0 >= 0xF0u && b0 <= 0xF4u) {
            uint8_t b1;
            if (i + 1u == len) {
                *out_valid_len = i;
                *out_incomplete_len = 1u;
                return;
            }
            b1 = p[i + 1u];
            if ((b1 & 0xC0u) != 0x80u ||
                (b0 == 0xF0u && b1 < 0x90u) ||
                (b0 == 0xF4u && b1 > 0x8Fu)) {
                *out_has_invalid = true;
                return;
            }
            if (i + 2u == len) {
                *out_valid_len = i;
                *out_incomplete_len = 2u;
                return;
            }
            if ((p[i + 2u] & 0xC0u) != 0x80u) {
                *out_has_invalid = true;
                return;
            }
            if (i + 3u == len) {
                *out_valid_len = i;
                *out_incomplete_len = 3u;
                return;
            }
            if ((p[i + 3u] & 0xC0u) != 0x80u) {
                *out_has_invalid = true;
                return;
            }
            i += 4u;
            continue;
        }
        *out_has_invalid = true;
        return;
    }

    *out_valid_len = len;
    *out_incomplete_len = 0u;
}

static void norm_append_raw(opslet_win_out_norm_t *n, const uint8_t *p, size_t len) {
    size_t avail;
    if (len == 0u || n->out_len >= OPSLET_WIN_NORM_OUT_CAP) {
        return;
    }
    avail = OPSLET_WIN_NORM_OUT_CAP - n->out_len;
    if (len > avail) {
        len = avail;
    }
    memcpy(n->out_buf + n->out_len, p, len);
    n->out_len += len;
}

static void norm_append_sanitized_utf8(opslet_win_out_norm_t *n, const uint8_t *p, size_t len) {
    static const uint8_t k_repl[3] = { 0xEFu, 0xBFu, 0xBDu };
    size_t i = 0u;

    while (i < len) {
        uint8_t b0 = p[i];
        if (b0 < 0x80u) {
            size_t start = i++;
            while (i < len && p[i] < 0x80u) {
                i++;
            }
            norm_append_raw(n, p + start, i - start);
            continue;
        }
        if (b0 >= 0xC2u && b0 <= 0xDFu && i + 1u < len && (p[i + 1u] & 0xC0u) == 0x80u) {
            norm_append_raw(n, p + i, 2u);
            i += 2u;
            continue;
        }
        if (b0 >= 0xE0u && b0 <= 0xEFu && i + 2u < len &&
            (p[i + 1u] & 0xC0u) == 0x80u && (p[i + 2u] & 0xC0u) == 0x80u) {
            uint8_t b1 = p[i + 1u];
            if ((b0 != 0xE0u || b1 >= 0xA0u) && (b0 != 0xEDu || b1 <= 0x9Fu)) {
                norm_append_raw(n, p + i, 3u);
                i += 3u;
                continue;
            }
        }
        if (b0 >= 0xF0u && b0 <= 0xF4u && i + 3u < len &&
            (p[i + 1u] & 0xC0u) == 0x80u &&
            (p[i + 2u] & 0xC0u) == 0x80u &&
            (p[i + 3u] & 0xC0u) == 0x80u) {
            uint8_t b1 = p[i + 1u];
            if ((b0 != 0xF0u || b1 >= 0x90u) && (b0 != 0xF4u || b1 <= 0x8Fu)) {
                norm_append_raw(n, p + i, 4u);
                i += 4u;
                continue;
            }
        }
        norm_append_raw(n, k_repl, 3u);
        i += 1u;
    }
}

static void norm_append_legacy(opslet_win_out_norm_t *n, const uint8_t *p, size_t len) {
    if (len == 0u) {
        return;
    }
    if (n->decode_legacy != NULL) {
        size_t avail = (n->out_len < OPSLET_WIN_NORM_OUT_CAP)
                           ? (OPSLET_WIN_NORM_OUT_CAP - n->out_len)
                           : 0u;
        if (avail > 0u) {
            size_t written = n->decode_legacy(p, len, n->out_buf + n->out_len, avail, n->cb_ctx);
            if (written > avail) {
                written = avail;
            }
            n->out_len += written;
        }
    } else {
        norm_append_sanitized_utf8(n, p, len);
    }
}

void opslet_win_out_norm_init(opslet_win_out_norm_t *n,
                              bool is_dbcs,
                              opslet_cp_to_utf8_fn decode_legacy,
                              opslet_is_dbcs_lead_fn is_lead_byte,
                              void *cb_ctx) {
    if (n == NULL) {
        return;
    }
    memset(n, 0, sizeof(*n));
    n->is_dbcs = is_dbcs;
    n->decode_legacy = decode_legacy;
    n->is_lead_byte = is_lead_byte;
    n->cb_ctx = cb_ctx;
}

size_t opslet_win_out_norm_drain(opslet_win_out_norm_t *n, uint8_t *dst, size_t dst_cap) {
    size_t avail;
    size_t take;

    if (n == NULL || dst == NULL || dst_cap == 0u || n->out_pos >= n->out_len) {
        return 0u;
    }
    avail = n->out_len - n->out_pos;
    take = (avail < dst_cap) ? avail : dst_cap;
    memcpy(dst, n->out_buf + n->out_pos, take);
    n->out_pos += take;
    if (n->out_pos >= n->out_len) {
        n->out_pos = 0u;
        n->out_len = 0u;
    }
    return take;
}

void opslet_win_out_norm_feed(opslet_win_out_norm_t *n, const uint8_t *src, size_t src_len) {
    uint8_t work[4u + OPSLET_WIN_NORM_RAW_CHUNK];
    size_t wlen = 0u;
    size_t pos = 0u;

    if (n == NULL || (src == NULL && src_len > 0u)) {
        return;
    }
    if (src_len > OPSLET_WIN_NORM_RAW_CHUNK) {
        src_len = OPSLET_WIN_NORM_RAW_CHUNK;
    }
    n->out_pos = 0u;
    n->out_len = 0u;

    if (n->tail_len > 0u) {
        memcpy(work, n->tail, n->tail_len);
        wlen = n->tail_len;
        n->tail_len = 0u;
    }
    if (src_len > 0u) {
        memcpy(work + wlen, src, src_len);
        wlen += src_len;
    }

    while (pos < wlen) {
        const uint8_t *nl = (const uint8_t *) memchr(work + pos, '\n', wlen - pos);
        if (nl != NULL) {
            const uint8_t *seg = work + pos;
            size_t seg_len = (size_t) (nl - seg) + 1u;
            if (!n->line_is_legacy) {
                size_t vlen = 0u;
                size_t inc_len = 0u;
                bool has_inv = false;
                utf8_scan_stream(seg, seg_len, &vlen, &inc_len, &has_inv);
                if (!has_inv && inc_len == 0u && vlen == seg_len) {
                    norm_append_raw(n, seg, seg_len);
                } else {
                    norm_append_legacy(n, seg, seg_len);
                }
            } else {
                norm_append_legacy(n, seg, seg_len);
            }
            n->line_is_legacy = false;
            pos += seg_len;
        } else {
            const uint8_t *rem = work + pos;
            size_t rem_len = wlen - pos;
            if (!n->line_is_legacy) {
                size_t vlen = 0u;
                size_t inc_len = 0u;
                bool has_inv = false;
                utf8_scan_stream(rem, rem_len, &vlen, &inc_len, &has_inv);
                if (!has_inv) {
                    if (vlen > 0u) {
                        norm_append_raw(n, rem, vlen);
                    }
                    if (inc_len > 0u) {
                        memcpy(n->tail, rem + vlen, inc_len);
                        n->tail_len = inc_len;
                    }
                    break;
                }
                n->line_is_legacy = true;
            }

            {
                size_t emit_len = rem_len;
                if (n->is_dbcs && n->is_lead_byte != NULL) {
                    size_t i = 0u;
                    while (i < rem_len) {
                        if (n->is_lead_byte(rem[i], n->cb_ctx)) {
                            if (i + 1u == rem_len) {
                                n->tail[0] = rem[i];
                                n->tail_len = 1u;
                                emit_len = rem_len - 1u;
                                break;
                            }
                            i += 2u;
                        } else {
                            i += 1u;
                        }
                    }
                }
                if (emit_len > 0u) {
                    norm_append_legacy(n, rem, emit_len);
                }
            }
            break;
        }
    }
}

void opslet_win_out_norm_flush_tail(opslet_win_out_norm_t *n) {
    uint8_t saved[4];
    size_t slen;

    if (n == NULL || n->tail_len == 0u) {
        return;
    }
    slen = n->tail_len;
    memcpy(saved, n->tail, slen);
    n->tail_len = 0u;
    norm_append_legacy(n, saved, slen);
}

/* =========================================================================
 * 3. Streaming UTF-8 -> UTF-16LE decoder (for Windows WriteConsoleW)
 * ========================================================================= */

void opslet_utf8_to_u16_init(opslet_utf8_to_u16_stream_t *s) {
    if (s != NULL) {
        memset(s, 0, sizeof(*s));
    }
}

static size_t emit_cp_u16(uint32_t cp, uint16_t *dst, size_t dst_pos, size_t dst_cap) {
    if (cp <= 0xFFFFu) {
        if (dst_pos + 1u > dst_cap) {
            return 0u;
        }
        dst[dst_pos] = (uint16_t) cp;
        return 1u;
    }
    if (dst_pos + 2u > dst_cap) {
        return 0u;
    }
    cp -= 0x10000u;
    dst[dst_pos] = (uint16_t) (0xD800u | (cp >> 10));
    dst[dst_pos + 1u] = (uint16_t) (0xDC00u | (cp & 0x3FFu));
    return 2u;
}

/* Helper reading byte at logical index idx across tail[0..tlen) + src[0..slen). */
static uint8_t stream_byte_at(const uint8_t *tail, size_t tlen,
                              const uint8_t *src, size_t idx) {
    return (idx < tlen) ? tail[idx] : src[idx - tlen];
}

size_t opslet_utf8_to_u16_feed(opslet_utf8_to_u16_stream_t *s,
                               const uint8_t *src, size_t src_len,
                               size_t *out_consumed,
                               uint16_t *dst, size_t dst_cap) {
    uint8_t prev_tail[4];
    size_t tlen = 0u;
    size_t total;
    size_t idx = 0u;
    size_t out_pos = 0u;
    bool stopped_incomplete = false;

    if (out_consumed != NULL) {
        *out_consumed = 0u;
    }
    if (s == NULL || dst == NULL || dst_cap == 0u || (src == NULL && src_len > 0u)) {
        return 0u;
    }
    if (s->tail_len > 0u) {
        tlen = s->tail_len;
        memcpy(prev_tail, s->tail, tlen);
    }
    total = tlen + src_len;

    while (idx < total) {
        uint8_t b0 = stream_byte_at(prev_tail, tlen, src, idx);
        uint32_t cp = 0xFFFDu;
        size_t adv = 1u;
        size_t need_u16 = 1u;

        if (b0 < 0x80u) {
            cp = (uint32_t) b0;
            adv = 1u;
        } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (idx + 1u >= total) {
                stopped_incomplete = true;
                break;
            }
            {
                uint8_t b1 = stream_byte_at(prev_tail, tlen, src, idx + 1u);
                if ((b1 & 0xC0u) == 0x80u) {
                    cp = ((uint32_t) (b0 & 0x1Fu) << 6) | (uint32_t) (b1 & 0x3Fu);
                    adv = 2u;
                }
            }
        } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
            if (idx + 1u >= total) {
                stopped_incomplete = true;
                break;
            }
            {
                uint8_t b1 = stream_byte_at(prev_tail, tlen, src, idx + 1u);
                if ((b1 & 0xC0u) == 0x80u &&
                    (b0 != 0xE0u || b1 >= 0xA0u) &&
                    (b0 != 0xEDu || b1 <= 0x9Fu)) {
                    if (idx + 2u >= total) {
                        stopped_incomplete = true;
                        break;
                    }
                    {
                        uint8_t b2 = stream_byte_at(prev_tail, tlen, src, idx + 2u);
                        if ((b2 & 0xC0u) == 0x80u) {
                            cp = ((uint32_t) (b0 & 0x0Fu) << 12) |
                                 ((uint32_t) (b1 & 0x3Fu) << 6) |
                                 (uint32_t) (b2 & 0x3Fu);
                            adv = 3u;
                        }
                    }
                }
            }
        } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
            if (idx + 1u >= total) {
                stopped_incomplete = true;
                break;
            }
            {
                uint8_t b1 = stream_byte_at(prev_tail, tlen, src, idx + 1u);
                if ((b1 & 0xC0u) == 0x80u &&
                    (b0 != 0xF0u || b1 >= 0x90u) &&
                    (b0 != 0xF4u || b1 <= 0x8Fu)) {
                    if (idx + 2u >= total) {
                        stopped_incomplete = true;
                        break;
                    }
                    {
                        uint8_t b2 = stream_byte_at(prev_tail, tlen, src, idx + 2u);
                        if ((b2 & 0xC0u) == 0x80u) {
                            if (idx + 3u >= total) {
                                stopped_incomplete = true;
                                break;
                            }
                            {
                                uint8_t b3 = stream_byte_at(prev_tail, tlen, src, idx + 3u);
                                if ((b3 & 0xC0u) == 0x80u) {
                                    cp = ((uint32_t) (b0 & 0x07u) << 18) |
                                         ((uint32_t) (b1 & 0x3Fu) << 12) |
                                         ((uint32_t) (b2 & 0x3Fu) << 6) |
                                         (uint32_t) (b3 & 0x3Fu);
                                    adv = 4u;
                                    need_u16 = 2u;
                                }
                            }
                        }
                    }
                }
            }
        }

        if (out_pos + need_u16 > dst_cap) {
            break;
        }
        out_pos += emit_cp_u16(cp, dst, out_pos, dst_cap);
        idx += adv;
    }

    if (idx < total) {
        if (stopped_incomplete) {
            size_t rem = total - idx;
            size_t k;
            for (k = 0u; k < rem && k < sizeof(s->tail); k++) {
                s->tail[k] = stream_byte_at(prev_tail, tlen, src, idx + k);
            }
            s->tail_len = (rem < sizeof(s->tail)) ? rem : sizeof(s->tail);
            if (out_consumed != NULL) {
                *out_consumed = src_len;
            }
            return out_pos;
        }
        /* Stopped because dst buffer is full; leave remaining unconsumed bytes in src (or tail). */
        if (idx < tlen) {
            size_t left_tail = tlen - idx;
            memmove(s->tail, prev_tail + idx, left_tail);
            s->tail_len = left_tail;
            if (out_consumed != NULL) {
                *out_consumed = 0u;
            }
        } else {
            s->tail_len = 0u;
            if (out_consumed != NULL) {
                *out_consumed = idx - tlen;
            }
        }
        return out_pos;
    }

    s->tail_len = 0u;
    if (out_consumed != NULL) {
        *out_consumed = src_len;
    }
    return out_pos;
}

size_t opslet_utf8_to_u16_flush(opslet_utf8_to_u16_stream_t *s,
                                uint16_t *dst, size_t dst_cap) {
    size_t n = 0u;
    if (s == NULL || dst == NULL || dst_cap == 0u || s->tail_len == 0u) {
        return 0u;
    }
    while (s->tail_len > 0u && n < dst_cap) {
        dst[n++] = 0xFFFDu;
        s->tail_len--;
    }
    return n;
}
