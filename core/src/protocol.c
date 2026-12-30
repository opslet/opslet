/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/protocol.h"
#include "opslet/sec.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* Prevent stack overflow DoS on deeply nested JSON containers */
#define OPSLET_JSON_MAX_DEPTH 30

/* =========================================================================
 * Common helpers & error names
 * ========================================================================= */

const char *opslet_err_name(int err_code) {
    switch (err_code) {
        case OPSLET_ERR_OK:                return "OK";
        case OPSLET_ERR_BAD_REQUEST:       return "BAD_REQUEST";
        case OPSLET_ERR_UNAUTHORIZED:      return "UNAUTHORIZED";
        case OPSLET_ERR_FORBIDDEN:         return "FORBIDDEN";
        case OPSLET_ERR_NOT_FOUND:         return "NOT_FOUND";
        case OPSLET_ERR_TIMEOUT:           return "TIMEOUT";
        case OPSLET_ERR_CONFLICT:          return "CONFLICT";
        case OPSLET_ERR_BUSY:              return "BUSY";
        case OPSLET_ERR_CHECKSUM_MISMATCH: return "CHECKSUM_MISMATCH";
        case OPSLET_ERR_INTERNAL_ERROR:    return "INTERNAL_ERROR";
        case OPSLET_ERR_NOT_SUPPORTED:     return "NOT_SUPPORTED";
        default:                           return "UNKNOWN";
    }
}

static bool is_json_ws(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

bool opslet_id_valid(const char *id, size_t len) {
    size_t i;
    if (id == NULL || len == 0 || len > OPSLET_MAX_ID_LEN) {
        return false;
    }
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char) id[i];
        if (c < 0x21u || c > 0x7Eu) {
            return false;
        }
    }
    return true;
}

/* Validate envelope op name: non-empty <domain>.<action> identifier. */
bool opslet_op_valid(const char *op, size_t len) {
    size_t i;
    bool has_dot = false;
    bool prev_dot = true;

    if (op == NULL || len < 3 || len > OPSLET_MAX_OP_LEN) {
        return false;
    }
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char) op[i];
        if (c == '.') {
            if (prev_dot || i + 1 == len) {
                return false;
            }
            has_dot = true;
            prev_dot = true;
        } else if ((c >= 'a' && c <= 'z') ||
                   (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') ||
                   c == '_' || c == '-') {
            prev_dot = false;
        } else {
            return false;
        }
    }
    return has_dot;
}

static bool is_valid_envelope_type(const char *type_str, size_t len) {
    if (type_str == NULL) {
        return false;
    }
    if (len == 3 && memcmp(type_str, "req", 3) == 0) {
        return true;
    }
    if (len == 4 && memcmp(type_str, "resp", 4) == 0) {
        return true;
    }
    if (len == 5 && memcmp(type_str, "event", 5) == 0) {
        return true;
    }
    return false;
}

/* =========================================================================
 * 16-byte binary stream frame codec
 * ========================================================================= */

static int frame_validate_hdr(const opslet_frame_hdr_t *hdr) {
    if (hdr->ver != OPSLET_PROTO_VER) {
        return OPSLET_E_VERSION;
    }
    if ((hdr->flags & (uint8_t) (~OPSLET_FLAG_MASK)) != 0u) {
        return OPSLET_E_FLAGS;
    }
    if (!opslet_stream_kind_valid(hdr->kind)) {
        return OPSLET_E_KIND;
    }
    if (hdr->stream_id == 0u) {
        return OPSLET_E_INVAL;
    }
    if (hdr->len > OPSLET_MAX_FRAME_PAYLOAD) {
        return OPSLET_E_OVERFLOW;
    }
    if (hdr->kind == (uint8_t) OPSLET_KIND_FILE_ACK && hdr->len != 0u) {
        return OPSLET_E_INVAL;
    }
    return OPSLET_OK;
}

int opslet_frame_encode_hdr(const opslet_frame_hdr_t *hdr,
                            uint8_t out_buf[OPSLET_FRAME_HDR_SIZE]) {
    int rc;

    if (hdr == NULL || out_buf == NULL) {
        return OPSLET_E_INVAL;
    }
    rc = frame_validate_hdr(hdr);
    if (rc != OPSLET_OK) {
        return rc;
    }

    out_buf[0] = (uint8_t) OPSLET_FRAME_MAGIC;
    out_buf[1] = (uint8_t) (((hdr->ver & 0x0Fu) << 4) | (hdr->flags & 0x0Fu));
    out_buf[2] = hdr->kind;
    out_buf[3] = 0x00u;
    opslet_put_u32be(out_buf + 4, hdr->stream_id);
    opslet_put_u32be(out_buf + 8, hdr->seq);
    opslet_put_u32be(out_buf + 12, hdr->len);
    return OPSLET_OK;
}

int opslet_frame_decode_hdr(const uint8_t *buf, size_t buf_len,
                            opslet_frame_hdr_t *out_hdr) {
    opslet_frame_hdr_t tmp;
    int rc;

    if (buf == NULL || out_hdr == NULL) {
        return OPSLET_E_INVAL;
    }
    if (buf_len < OPSLET_FRAME_HDR_SIZE) {
        return OPSLET_E_TRUNCATED;
    }
    if (buf[0] != (uint8_t) OPSLET_FRAME_MAGIC) {
        return OPSLET_E_MAGIC;
    }

    tmp.ver = (uint8_t) ((buf[1] >> 4) & 0x0Fu);
    tmp.flags = (uint8_t) (buf[1] & 0x0Fu);
    tmp.kind = buf[2];
    /* Byte 3 (reserved) is ignored on receive per spec section 4.1 */
    tmp.stream_id = opslet_get_u32be(buf + 4);
    tmp.seq = opslet_get_u32be(buf + 8);
    tmp.len = opslet_get_u32be(buf + 12);

    rc = frame_validate_hdr(&tmp);
    if (rc != OPSLET_OK) {
        return rc;
    }

    *out_hdr = tmp;
    return OPSLET_OK;
}

int opslet_frame_encode(const opslet_frame_hdr_t *hdr, const void *payload,
                        uint8_t *out_buf, size_t out_cap, size_t *out_written) {
    size_t total;
    int rc;

    if (out_written != NULL) {
        *out_written = 0;
    }
    if (hdr == NULL || out_buf == NULL) {
        return OPSLET_E_INVAL;
    }
    rc = frame_validate_hdr(hdr);
    if (rc != OPSLET_OK) {
        return rc;
    }
    if (hdr->len > 0 && payload == NULL) {
        return OPSLET_E_INVAL;
    }

    total = (size_t) OPSLET_FRAME_HDR_SIZE + (size_t) hdr->len;
    if (out_cap < total) {
        return OPSLET_E_OVERFLOW;
    }

    rc = opslet_frame_encode_hdr(hdr, out_buf);
    if (rc != OPSLET_OK) {
        return rc;
    }
    if (hdr->len > 0) {
        memcpy(out_buf + OPSLET_FRAME_HDR_SIZE, payload, (size_t) hdr->len);
    }
    if (out_written != NULL) {
        *out_written = total;
    }
    return OPSLET_OK;
}

int opslet_frame_decode_one(const uint8_t *buf, size_t buf_len,
                            opslet_frame_view_t *out_frame) {
    opslet_frame_hdr_t hdr;
    int rc;

    if (buf == NULL || out_frame == NULL) {
        return OPSLET_E_INVAL;
    }

    rc = opslet_frame_decode_hdr(buf, buf_len, &hdr);
    if (rc != OPSLET_OK) {
        return rc;
    }
    if (buf_len - OPSLET_FRAME_HDR_SIZE < (size_t) hdr.len) {
        return OPSLET_E_TRUNCATED;
    }
    if (buf_len - OPSLET_FRAME_HDR_SIZE > (size_t) hdr.len) {
        return OPSLET_E_INVAL;
    }

    out_frame->hdr = hdr;
    out_frame->payload = (hdr.len > 0) ? (buf + OPSLET_FRAME_HDR_SIZE) : NULL;
    return OPSLET_OK;
}

/* Decode the next binary stream frame at *io_offset without copying payload;
 * advances *io_offset by 16 + payload_len so callers can walk batched bodies. */
int opslet_frame_decode_next(const uint8_t *buf, size_t buf_len,
                             size_t *io_offset, opslet_frame_view_t *out_frame) {
    opslet_frame_hdr_t hdr;
    size_t offset;
    size_t remaining;
    int rc;

    if (io_offset == NULL || out_frame == NULL) {
        return OPSLET_E_INVAL;
    }
    offset = *io_offset;
    if (offset > buf_len) {
        return OPSLET_E_INVAL;
    }
    if (offset == buf_len) {
        return 0;
    }
    if (buf == NULL) {
        return OPSLET_E_INVAL;
    }

    remaining = buf_len - offset;
    rc = opslet_frame_decode_hdr(buf + offset, remaining, &hdr);
    if (rc != OPSLET_OK) {
        return rc;
    }
    if (remaining - OPSLET_FRAME_HDR_SIZE < (size_t) hdr.len) {
        return OPSLET_E_TRUNCATED;
    }

    out_frame->hdr = hdr;
    out_frame->payload = (hdr.len > 0) ? (buf + offset + OPSLET_FRAME_HDR_SIZE) : NULL;
    *io_offset = offset + OPSLET_FRAME_HDR_SIZE + (size_t) hdr.len;
    return 1;
}

/* =========================================================================
 * Lightweight JSON string escaping & dynamic builder buffer
 * ========================================================================= */

void opslet_jbuf_init(opslet_jbuf_t *jb) {
    if (jb == NULL) {
        return;
    }
    jb->data = NULL;
    jb->len = 0;
    jb->cap = 0;
    jb->err = OPSLET_OK;
}

void opslet_jbuf_free(opslet_jbuf_t *jb) {
    if (jb == NULL) {
        return;
    }
    free(jb->data);
    jb->data = NULL;
    jb->len = 0;
    jb->cap = 0;
    jb->err = OPSLET_OK;
}

/* Sticky-error append buffer: once jb->err is non-zero, subsequent appends
 * become no-ops and opslet_jbuf_detach() cleans up and returns NULL. */
static int jbuf_reserve(opslet_jbuf_t *jb, size_t extra) {
    size_t need;
    size_t new_cap;
    char *grown;

    if (jb == NULL) {
        return OPSLET_E_INVAL;
    }
    if (jb->err != OPSLET_OK) {
        return jb->err;
    }
    if (extra > (SIZE_MAX - 1u) - jb->len) {
        jb->err = OPSLET_E_OVERFLOW;
        return jb->err;
    }
    need = jb->len + extra + 1u;
    if (need <= jb->cap) {
        return OPSLET_OK;
    }

    new_cap = (jb->cap == 0) ? 128u : jb->cap;
    while (new_cap < need) {
        if (new_cap > SIZE_MAX / 2u) {
            new_cap = need;
            break;
        }
        new_cap *= 2u;
    }

    grown = (char *) realloc(jb->data, new_cap);
    if (grown == NULL) {
        jb->err = OPSLET_E_NOMEM;
        return jb->err;
    }
    jb->data = grown;
    jb->cap = new_cap;
    return OPSLET_OK;
}

char *opslet_jbuf_detach(opslet_jbuf_t *jb, size_t *out_len) {
    char *res;

    if (jb == NULL) {
        if (out_len != NULL) {
            *out_len = 0;
        }
        return NULL;
    }
    if (jb->err != OPSLET_OK) {
        opslet_jbuf_free(jb);
        if (out_len != NULL) {
            *out_len = 0;
        }
        return NULL;
    }
    if (jb->data == NULL) {
        if (jbuf_reserve(jb, 0) != OPSLET_OK) {
            opslet_jbuf_free(jb);
            if (out_len != NULL) {
                *out_len = 0;
            }
            return NULL;
        }
        jb->data[0] = '\0';
    }

    res = jb->data;
    if (out_len != NULL) {
        *out_len = jb->len;
    }
    jb->data = NULL;
    jb->len = 0;
    jb->cap = 0;
    jb->err = OPSLET_OK;
    return res;
}

int opslet_jbuf_append_raw(opslet_jbuf_t *jb, const char *s, size_t len) {
    int rc;

    if (jb == NULL) {
        return OPSLET_E_INVAL;
    }
    if (jb->err != OPSLET_OK) {
        return jb->err;
    }
    if (len == 0) {
        return OPSLET_OK;
    }
    if (s == NULL) {
        jb->err = OPSLET_E_INVAL;
        return jb->err;
    }
    rc = jbuf_reserve(jb, len);
    if (rc != OPSLET_OK) {
        return rc;
    }
    memcpy(jb->data + jb->len, s, len);
    jb->len += len;
    jb->data[jb->len] = '\0';
    return OPSLET_OK;
}

int opslet_jbuf_append_cstr(opslet_jbuf_t *jb, const char *s) {
    if (jb == NULL) {
        return OPSLET_E_INVAL;
    }
    if (jb->err != OPSLET_OK) {
        return jb->err;
    }
    if (s == NULL) {
        jb->err = OPSLET_E_INVAL;
        return OPSLET_E_INVAL;
    }
    return opslet_jbuf_append_raw(jb, s, strlen(s));
}

int opslet_jbuf_append_char(opslet_jbuf_t *jb, char c) {
    return opslet_jbuf_append_raw(jb, &c, 1u);
}

static int json_escaped_len(const char *src, size_t src_len, size_t *out_len) {
    size_t i;
    size_t total = 0;

    for (i = 0; i < src_len; i++) {
        unsigned char c = (unsigned char) src[i];
        size_t add;
        switch (c) {
            case '"':
            case '\\':
            case '\b':
            case '\f':
            case '\n':
            case '\r':
            case '\t':
                add = 2u;
                break;
            default:
                add = (c < 0x20u) ? 6u : 1u; /* \u00XX for other control chars */
                break;
        }
        if (add > SIZE_MAX - total) {
            return OPSLET_E_OVERFLOW;
        }
        total += add;
    }
    *out_len = total;
    return OPSLET_OK;
}

static size_t json_write_escaped(const char *src, size_t src_len, char *dst) {
    static const char hex_lut[] = "0123456789abcdef";
    size_t i;
    size_t pos = 0;

    for (i = 0; i < src_len; i++) {
        unsigned char c = (unsigned char) src[i];
        switch (c) {
            case '"':  dst[pos++] = '\\'; dst[pos++] = '"';  break;
            case '\\': dst[pos++] = '\\'; dst[pos++] = '\\'; break;
            case '\b': dst[pos++] = '\\'; dst[pos++] = 'b';  break;
            case '\f': dst[pos++] = '\\'; dst[pos++] = 'f';  break;
            case '\n': dst[pos++] = '\\'; dst[pos++] = 'n';  break;
            case '\r': dst[pos++] = '\\'; dst[pos++] = 'r';  break;
            case '\t': dst[pos++] = '\\'; dst[pos++] = 't';  break;
            default:
                if (c < 0x20u) {
                    dst[pos++] = '\\';
                    dst[pos++] = 'u';
                    dst[pos++] = '0';
                    dst[pos++] = '0';
                    dst[pos++] = hex_lut[(c >> 4) & 0x0Fu];
                    dst[pos++] = hex_lut[c & 0x0Fu];
                } else {
                    dst[pos++] = (char) c;
                }
                break;
        }
    }
    return pos;
}

int opslet_json_escape_str(const char *src, size_t src_len,
                           char *out_buf, size_t out_cap, size_t *out_len) {
    size_t needed = 0;
    int rc;

    if (src == NULL && src_len > 0) {
        return OPSLET_E_INVAL;
    }

    rc = json_escaped_len(src, src_len, &needed);
    if (rc != OPSLET_OK) {
        if (out_buf != NULL && out_cap > 0) {
            out_buf[0] = '\0';
        }
        if (out_len != NULL) {
            *out_len = 0;
        }
        return rc;
    }
    if (out_len != NULL) {
        *out_len = needed;
    }
    if (out_buf == NULL || out_cap == 0 || needed >= out_cap) {
        if (out_buf != NULL && out_cap > 0) {
            out_buf[0] = '\0';
        }
        return OPSLET_E_OVERFLOW;
    }

    if (src_len > 0) {
        (void) json_write_escaped(src, src_len, out_buf);
    }
    out_buf[needed] = '\0';
    return OPSLET_OK;
}

int opslet_jbuf_append_json_str(opslet_jbuf_t *jb, const char *s, size_t len) {
    size_t esc_len = 0;
    int rc;

    if (jb == NULL) {
        return OPSLET_E_INVAL;
    }
    if (jb->err != OPSLET_OK) {
        return jb->err;
    }
    if (s == NULL && len > 0) {
        jb->err = OPSLET_E_INVAL;
        return jb->err;
    }

    rc = json_escaped_len(s, len, &esc_len);
    if (rc != OPSLET_OK || esc_len > SIZE_MAX - 2u) {
        jb->err = OPSLET_E_OVERFLOW;
        return jb->err;
    }
    rc = jbuf_reserve(jb, esc_len + 2u);
    if (rc != OPSLET_OK) {
        return rc;
    }

    jb->data[jb->len++] = '"';
    if (len > 0) {
        jb->len += json_write_escaped(s, len, jb->data + jb->len);
    }
    jb->data[jb->len++] = '"';
    jb->data[jb->len] = '\0';
    return OPSLET_OK;
}

int opslet_jbuf_append_json_cstr(opslet_jbuf_t *jb, const char *s) {
    if (s == NULL) {
        return opslet_jbuf_append_json_str(jb, "", 0);
    }
    return opslet_jbuf_append_json_str(jb, s, strlen(s));
}

int opslet_jbuf_append_json_sanitized_bytes(opslet_jbuf_t *jb,
                                            const char *src, size_t len) {
    static const char hex_lut[] = "0123456789abcdef";
    static const char utf8_repl[] = "\xEF\xBF\xBD";
    const uint8_t *p = (const uint8_t *) src;
    size_t i = 0u;

    if (jb == NULL) {
        return OPSLET_E_INVAL;
    }
    if (jb->err != OPSLET_OK) {
        return jb->err;
    }
    if (src == NULL && len > 0u) {
        jb->err = OPSLET_E_INVAL;
        return jb->err;
    }

    if (opslet_jbuf_append_char(jb, '"') != OPSLET_OK) {
        return jb->err;
    }
    if (len == 0u) {
        return opslet_jbuf_append_char(jb, '"');
    }

    while (i < len) {
        size_t span_start = i;
        while (i < len) {
            uint8_t b0 = p[i];
            if (b0 >= 0x20u && b0 < 0x80u && b0 != (uint8_t) '"' && b0 != (uint8_t) '\\') {
                i++;
                continue;
            }
            if (b0 >= 0xC2u && b0 <= 0xDFu) {
                if (i + 1u < len && (p[i + 1u] & 0xC0u) == 0x80u) {
                    i += 2u;
                    continue;
                }
            } else if (b0 >= 0xE0u && b0 <= 0xEFu) {
                if (i + 2u < len &&
                    (p[i + 1u] & 0xC0u) == 0x80u &&
                    (p[i + 2u] & 0xC0u) == 0x80u) {
                    uint8_t b1 = p[i + 1u];
                    if ((b0 == 0xE0u && b1 >= 0xA0u) ||
                        (b0 == 0xEDu && b1 <= 0x9Fu) ||
                        (b0 != 0xE0u && b0 != 0xEDu)) {
                        i += 3u;
                        continue;
                    }
                }
            } else if (b0 >= 0xF0u && b0 <= 0xF4u) {
                if (i + 3u < len &&
                    (p[i + 1u] & 0xC0u) == 0x80u &&
                    (p[i + 2u] & 0xC0u) == 0x80u &&
                    (p[i + 3u] & 0xC0u) == 0x80u) {
                    uint8_t b1 = p[i + 1u];
                    if ((b0 == 0xF0u && b1 >= 0x90u) ||
                        (b0 == 0xF4u && b1 <= 0x8Fu) ||
                        (b0 >= 0xF1u && b0 <= 0xF3u)) {
                        i += 4u;
                        continue;
                    }
                }
            }
            break;
        }

        if (i > span_start) {
            if (opslet_jbuf_append_raw(jb, src + span_start, i - span_start) != OPSLET_OK) {
                return jb->err;
            }
        }
        if (i >= len) {
            break;
        }

        {
            uint8_t c = p[i++];
            int rc;
            switch (c) {
                case '"':  rc = opslet_jbuf_append_raw(jb, "\\\"", 2u); break;
                case '\\': rc = opslet_jbuf_append_raw(jb, "\\\\", 2u); break;
                case '\b': rc = opslet_jbuf_append_raw(jb, "\\b", 2u);  break;
                case '\f': rc = opslet_jbuf_append_raw(jb, "\\f", 2u);  break;
                case '\n': rc = opslet_jbuf_append_raw(jb, "\\n", 2u);  break;
                case '\r': rc = opslet_jbuf_append_raw(jb, "\\r", 2u);  break;
                case '\t': rc = opslet_jbuf_append_raw(jb, "\\t", 2u);  break;
                default:
                    if (c > 0x00u && c < 0x20u) {
                        char esc[6];
                        esc[0] = '\\';
                        esc[1] = 'u';
                        esc[2] = '0';
                        esc[3] = '0';
                        esc[4] = hex_lut[(c >> 4) & 0x0Fu];
                        esc[5] = hex_lut[c & 0x0Fu];
                        rc = opslet_jbuf_append_raw(jb, esc, 6u);
                    } else {
                        rc = opslet_jbuf_append_raw(jb, utf8_repl, 3u);
                    }
                    break;
            }
            if (rc != OPSLET_OK) {
                return rc;
            }
        }
    }

    return opslet_jbuf_append_char(jb, '"');
}

int opslet_jbuf_append_u64(opslet_jbuf_t *jb, uint64_t v) {
    char tmp[32];
    size_t pos = sizeof(tmp);

    if (v == 0) {
        return opslet_jbuf_append_char(jb, '0');
    }
    while (v > 0) {
        tmp[--pos] = (char) ('0' + (v % 10u));
        v /= 10u;
    }
    return opslet_jbuf_append_raw(jb, tmp + pos, sizeof(tmp) - pos);
}

int opslet_jbuf_append_i64(opslet_jbuf_t *jb, int64_t v) {
    uint64_t mag;

    if (v < 0) {
        int rc = opslet_jbuf_append_char(jb, '-');
        if (rc != OPSLET_OK) {
            return rc;
        }
        /* Safe negation without signed overflow on INT64_MIN */
        mag = (uint64_t) (-(v + 1)) + 1u;
    } else {
        mag = (uint64_t) v;
    }
    return opslet_jbuf_append_u64(jb, mag);
}

int opslet_jbuf_append_bool(opslet_jbuf_t *jb, bool v) {
    return v ? opslet_jbuf_append_raw(jb, "true", 4u)
             : opslet_jbuf_append_raw(jb, "false", 5u);
}

/* =========================================================================
 * Strict RFC 8259 JSON syntax validation & built-in scanner
 * ========================================================================= */

typedef struct {
    const char *s;
    size_t      len;
    size_t      pos;
    int         depth;
} json_scanner_t;

static void scan_skip_ws(json_scanner_t *sc) {
    while (sc->pos < sc->len && is_json_ws(sc->s[sc->pos])) {
        sc->pos++;
    }
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static bool parse_hex4(const char *p, uint32_t *out) {
    uint32_t val = 0;
    int i;

    for (i = 0; i < 4; i++) {
        int h = hex_val(p[i]);
        if (h < 0) {
            return false;
        }
        val = (val << 4) | (uint32_t) h;
    }
    *out = val;
    return true;
}

static size_t encode_utf8(uint32_t cp, char *dst) {
    if (cp <= 0x7Fu) {
        dst[0] = (char) cp;
        return 1u;
    }
    if (cp <= 0x7FFu) {
        dst[0] = (char) (0xC0u | (cp >> 6));
        dst[1] = (char) (0x80u | (cp & 0x3Fu));
        return 2u;
    }
    if (cp <= 0xFFFFu) {
        dst[0] = (char) (0xE0u | (cp >> 12));
        dst[1] = (char) (0x80u | ((cp >> 6) & 0x3Fu));
        dst[2] = (char) (0x80u | (cp & 0x3Fu));
        return 3u;
    }
    dst[0] = (char) (0xF0u | (cp >> 18));
    dst[1] = (char) (0x80u | ((cp >> 12) & 0x3Fu));
    dst[2] = (char) (0x80u | ((cp >> 6) & 0x3Fu));
    dst[3] = (char) (0x80u | (cp & 0x3Fu));
    return 4u;
}

/* Unescape a JSON string token (including surrounding quotes) into a newly allocated buffer.
 * Rejects embedded NUL (\u0000) and unpaired UTF-16 surrogates to prevent C-string truncation. */
static int json_unescape_token_alloc(const char *tok_buf, size_t tok_len,
                                     char **out_str, size_t *out_len) {
    char *buf;
    size_t i;
    size_t pos = 0;
    size_t inner_len;
    const char *s;

    if (tok_buf == NULL || tok_len < 2u || tok_buf[0] != '"' || tok_buf[tok_len - 1u] != '"') {
        return OPSLET_E_INVAL;
    }

    s = tok_buf + 1u;
    inner_len = tok_len - 2u;
    /* Unescaped UTF-8 output is always <= raw JSON escaped length */
    buf = (char *) malloc(inner_len + 1u);
    if (buf == NULL) {
        return OPSLET_E_NOMEM;
    }

    for (i = 0; i < inner_len; i++) {
        if (s[i] != '\\') {
            if ((unsigned char) s[i] < 0x20u) {
                free(buf);
                return OPSLET_E_JSON;
            }
            buf[pos++] = s[i];
            continue;
        }
        if (i + 1u >= inner_len) {
            free(buf);
            return OPSLET_E_JSON;
        }
        i++;
        switch (s[i]) {
            case '"':  buf[pos++] = '"';  break;
            case '\\': buf[pos++] = '\\'; break;
            case '/':  buf[pos++] = '/';  break;
            case 'b':  buf[pos++] = '\b'; break;
            case 'f':  buf[pos++] = '\f'; break;
            case 'n':  buf[pos++] = '\n'; break;
            case 'r':  buf[pos++] = '\r'; break;
            case 't':  buf[pos++] = '\t'; break;
            case 'u': {
                uint32_t cp = 0;
                if (inner_len - (i + 1u) < 4u || !parse_hex4(s + i + 1u, &cp)) {
                    free(buf);
                    return OPSLET_E_JSON;
                }
                i += 4u;
                if (cp == 0u) {
                    free(buf);
                    return OPSLET_E_JSON;
                }
                /* Handle UTF-16 surrogate pair */
                if (cp >= 0xD800u && cp <= 0xDBFFu) {
                    uint32_t low = 0;
                    if (inner_len - (i + 1u) >= 6u &&
                        s[i + 1u] == '\\' && s[i + 2u] == 'u' &&
                        parse_hex4(s + i + 3u, &low) &&
                        low >= 0xDC00u && low <= 0xDFFFu) {
                        cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
                        i += 6u;
                    } else {
                        free(buf);
                        return OPSLET_E_JSON;
                    }
                } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                    free(buf);
                    return OPSLET_E_JSON;
                }
                pos += encode_utf8(cp, buf + pos);
                break;
            }
            default:
                free(buf);
                return OPSLET_E_JSON;
        }
    }

    buf[pos] = '\0';
    *out_str = buf;
    if (out_len != NULL) {
        *out_len = pos;
    }
    return OPSLET_OK;
}

/* Exact decimal JSON integer parsers (zero float math, full 64-bit precision across 32/64-bit) */
static int parse_i64_token(const char *buf, size_t len, int64_t *out_val) {
    size_t i = 0;
    bool neg = false;
    bool overflow = false;
    uint64_t acc = 0;
    uint64_t limit;

    if (buf == NULL || len == 0 || out_val == NULL) {
        return OPSLET_E_INVAL;
    }
    if (buf[0] == '-') {
        neg = true;
        i++;
    }
    if (i >= len) {
        return OPSLET_E_INVAL;
    }
    limit = neg ? ((uint64_t) INT64_MAX + 1u) : (uint64_t) INT64_MAX;
    if (buf[i] == '0') {
        if (i + 1u < len && buf[i + 1u] >= '0' && buf[i + 1u] <= '9') {
            return OPSLET_E_INVAL;
        }
        i++;
    } else if (buf[i] >= '1' && buf[i] <= '9') {
        while (i < len && buf[i] >= '0' && buf[i] <= '9') {
            uint64_t digit = (uint64_t) (buf[i] - '0');
            if (!overflow) {
                if (acc > (limit - digit) / 10u) {
                    overflow = true;
                } else {
                    acc = acc * 10u + digit;
                }
            }
            i++;
        }
    } else {
        return OPSLET_E_INVAL;
    }

    /* Reject non-integer fractional / exponent forms; allow exact .0 / .000 */
    if (i < len) {
        if (buf[i] == '.') {
            i++;
            if (i >= len || buf[i] < '0' || buf[i] > '9') {
                return OPSLET_E_INVAL;
            }
            while (i < len && buf[i] == '0') {
                i++;
            }
            if (i != len) {
                return OPSLET_E_INVAL;
            }
        } else {
            return OPSLET_E_INVAL;
        }
    }

    if (overflow) {
        return OPSLET_E_OVERFLOW;
    }

    if (neg) {
        if (acc == (uint64_t) INT64_MAX + 1u) {
            *out_val = INT64_MIN;
        } else {
            *out_val = -(int64_t) acc;
        }
    } else {
        *out_val = (int64_t) acc;
    }
    return OPSLET_OK;
}

static int parse_u64_token(const char *buf, size_t len, uint64_t *out_val) {
    size_t i = 0;
    bool neg = false;
    bool overflow = false;
    uint64_t acc = 0;

    if (buf == NULL || len == 0 || out_val == NULL) {
        return OPSLET_E_INVAL;
    }
    if (buf[0] == '-') {
        neg = true;
        i++;
    }
    if (i >= len) {
        return OPSLET_E_INVAL;
    }
    if (buf[i] == '0') {
        if (i + 1u < len && buf[i + 1u] >= '0' && buf[i + 1u] <= '9') {
            return OPSLET_E_INVAL;
        }
        i++;
    } else if (buf[i] >= '1' && buf[i] <= '9') {
        while (i < len && buf[i] >= '0' && buf[i] <= '9') {
            uint64_t digit = (uint64_t) (buf[i] - '0');
            if (!overflow) {
                if (acc > (UINT64_MAX - digit) / 10u) {
                    overflow = true;
                } else {
                    acc = acc * 10u + digit;
                }
            }
            i++;
        }
    } else {
        return OPSLET_E_INVAL;
    }

    /* Reject non-integer fractional / exponent forms; allow exact .0 / .000 */
    if (i < len) {
        if (buf[i] == '.') {
            i++;
            if (i >= len || buf[i] < '0' || buf[i] > '9') {
                return OPSLET_E_INVAL;
            }
            while (i < len && buf[i] == '0') {
                i++;
            }
            if (i != len) {
                return OPSLET_E_INVAL;
            }
        } else {
            return OPSLET_E_INVAL;
        }
    }

    if (neg) {
        if (acc == 0u && !overflow) {
            *out_val = 0u;
            return OPSLET_OK;
        }
        return OPSLET_E_OVERFLOW;
    }
    if (overflow) {
        return OPSLET_E_OVERFLOW;
    }

    *out_val = acc;
    return OPSLET_OK;
}

static bool tok_is_null(const char *buf, size_t len) {
    return buf != NULL && len == 4u && memcmp(buf, "null", 4u) == 0;
}

static void copy_err_msg_trunc(char out_msg[OPSLET_MAX_ERR_MSG_LEN + 1u],
                               const char *src, size_t src_len) {
    size_t copy_len = src_len;
    if (copy_len > OPSLET_MAX_ERR_MSG_LEN) {
        copy_len = OPSLET_MAX_ERR_MSG_LEN;
        /* Avoid splitting a multi-byte UTF-8 sequence when truncating */
        while (copy_len > 0 && (((unsigned char) src[copy_len] & 0xC0u) == 0x80u)) {
            copy_len--;
        }
    }
    if (copy_len > 0) {
        memcpy(out_msg, src, copy_len);
    }
    out_msg[copy_len] = '\0';
}

static int scan_string(json_scanner_t *sc) {
    if (sc->pos >= sc->len || sc->s[sc->pos] != '"') {
        return OPSLET_E_JSON;
    }
    sc->pos++;
    while (sc->pos < sc->len) {
        unsigned char c = (unsigned char) sc->s[sc->pos++];
        if (c == '"') {
            return OPSLET_OK;
        }
        if (c < 0x20u) {
            return OPSLET_E_JSON;
        }
        if (c == '\\') {
            unsigned char esc;
            if (sc->pos >= sc->len) {
                return OPSLET_E_JSON;
            }
            esc = (unsigned char) sc->s[sc->pos++];
            switch (esc) {
                case '"':
                case '\\':
                case '/':
                case 'b':
                case 'f':
                case 'n':
                case 'r':
                case 't':
                    break;
                case 'u': {
                    uint32_t cp = 0;
                    if (sc->len - sc->pos < 4u || !parse_hex4(sc->s + sc->pos, &cp)) {
                        return OPSLET_E_JSON;
                    }
                    sc->pos += 4u;
                    if (cp == 0u) {
                        /* Reject \u0000 to prevent C-string NUL truncation attacks */
                        return OPSLET_E_JSON;
                    }
                    if (cp >= 0xD800u && cp <= 0xDBFFu) {
                        uint32_t low = 0;
                        if (sc->len - sc->pos < 6u ||
                            sc->s[sc->pos] != '\\' || sc->s[sc->pos + 1u] != 'u' ||
                            !parse_hex4(sc->s + sc->pos + 2u, &low) ||
                            low < 0xDC00u || low > 0xDFFFu) {
                            return OPSLET_E_JSON;
                        }
                        sc->pos += 6u;
                    } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                        return OPSLET_E_JSON;
                    }
                    break;
                }
                default:
                    return OPSLET_E_JSON;
            }
        }
    }
    return OPSLET_E_JSON;
}

static int scan_number(json_scanner_t *sc) {
    if (sc->pos < sc->len && sc->s[sc->pos] == '-') {
        sc->pos++;
    }
    if (sc->pos >= sc->len) {
        return OPSLET_E_JSON;
    }
    if (sc->s[sc->pos] == '0') {
        sc->pos++;
    } else if (sc->s[sc->pos] >= '1' && sc->s[sc->pos] <= '9') {
        sc->pos++;
        while (sc->pos < sc->len && sc->s[sc->pos] >= '0' && sc->s[sc->pos] <= '9') {
            sc->pos++;
        }
    } else {
        return OPSLET_E_JSON;
    }

    if (sc->pos < sc->len && sc->s[sc->pos] == '.') {
        sc->pos++;
        if (sc->pos >= sc->len || sc->s[sc->pos] < '0' || sc->s[sc->pos] > '9') {
            return OPSLET_E_JSON;
        }
        while (sc->pos < sc->len && sc->s[sc->pos] >= '0' && sc->s[sc->pos] <= '9') {
            sc->pos++;
        }
    }

    if (sc->pos < sc->len && (sc->s[sc->pos] == 'e' || sc->s[sc->pos] == 'E')) {
        sc->pos++;
        if (sc->pos < sc->len && (sc->s[sc->pos] == '+' || sc->s[sc->pos] == '-')) {
            sc->pos++;
        }
        if (sc->pos >= sc->len || sc->s[sc->pos] < '0' || sc->s[sc->pos] > '9') {
            return OPSLET_E_JSON;
        }
        while (sc->pos < sc->len && sc->s[sc->pos] >= '0' && sc->s[sc->pos] <= '9') {
            sc->pos++;
        }
    }

    return OPSLET_OK;
}

static int scan_value(json_scanner_t *sc);

static int scan_object(json_scanner_t *sc) {
    if (sc->pos >= sc->len || sc->s[sc->pos] != '{') {
        return OPSLET_E_JSON;
    }
    if (sc->depth >= OPSLET_JSON_MAX_DEPTH) {
        return OPSLET_E_JSON;
    }
    sc->depth++;
    sc->pos++;
    scan_skip_ws(sc);

    if (sc->pos < sc->len && sc->s[sc->pos] == '}') {
        sc->pos++;
        sc->depth--;
        return OPSLET_OK;
    }

    for (;;) {
        int rc;
        scan_skip_ws(sc);
        rc = scan_string(sc);
        if (rc != OPSLET_OK) {
            return rc;
        }
        scan_skip_ws(sc);
        if (sc->pos >= sc->len || sc->s[sc->pos] != ':') {
            return OPSLET_E_JSON;
        }
        sc->pos++;
        rc = scan_value(sc);
        if (rc != OPSLET_OK) {
            return rc;
        }
        scan_skip_ws(sc);
        if (sc->pos >= sc->len) {
            return OPSLET_E_JSON;
        }
        if (sc->s[sc->pos] == ',') {
            sc->pos++;
            continue;
        }
        if (sc->s[sc->pos] == '}') {
            sc->pos++;
            sc->depth--;
            return OPSLET_OK;
        }
        return OPSLET_E_JSON;
    }
}

static int scan_array(json_scanner_t *sc) {
    if (sc->pos >= sc->len || sc->s[sc->pos] != '[') {
        return OPSLET_E_JSON;
    }
    if (sc->depth >= OPSLET_JSON_MAX_DEPTH) {
        return OPSLET_E_JSON;
    }
    sc->depth++;
    sc->pos++;
    scan_skip_ws(sc);

    if (sc->pos < sc->len && sc->s[sc->pos] == ']') {
        sc->pos++;
        sc->depth--;
        return OPSLET_OK;
    }

    for (;;) {
        int rc = scan_value(sc);
        if (rc != OPSLET_OK) {
            return rc;
        }
        scan_skip_ws(sc);
        if (sc->pos >= sc->len) {
            return OPSLET_E_JSON;
        }
        if (sc->s[sc->pos] == ',') {
            sc->pos++;
            continue;
        }
        if (sc->s[sc->pos] == ']') {
            sc->pos++;
            sc->depth--;
            return OPSLET_OK;
        }
        return OPSLET_E_JSON;
    }
}

static int scan_value(json_scanner_t *sc) {
    char c;

    scan_skip_ws(sc);
    if (sc->pos >= sc->len) {
        return OPSLET_E_JSON;
    }
    c = sc->s[sc->pos];
    if (c == '{') {
        return scan_object(sc);
    }
    if (c == '[') {
        return scan_array(sc);
    }
    if (c == '"') {
        return scan_string(sc);
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        return scan_number(sc);
    }
    if (c == 't' && sc->len - sc->pos >= 4u && memcmp(sc->s + sc->pos, "true", 4u) == 0) {
        sc->pos += 4u;
        return OPSLET_OK;
    }
    if (c == 'f' && sc->len - sc->pos >= 5u && memcmp(sc->s + sc->pos, "false", 5u) == 0) {
        sc->pos += 5u;
        return OPSLET_OK;
    }
    if (c == 'n' && sc->len - sc->pos >= 4u && memcmp(sc->s + sc->pos, "null", 4u) == 0) {
        sc->pos += 4u;
        return OPSLET_OK;
    }
    return OPSLET_E_JSON;
}

/* Validate that json[0..json_len) is a single complete JSON container matching expected_open ('{' or '[') */
static int validate_json_container(const char *json, size_t json_len, char expected_open,
                                   size_t *out_start, size_t *out_len) {
    json_scanner_t sc;
    size_t start;
    size_t end_pos;
    int rc;

    if (json == NULL || json_len == 0) {
        return OPSLET_E_JSON;
    }
    if (json_len > (size_t) (INT_MAX / 2)) {
        return OPSLET_E_OVERFLOW;
    }
    if (memchr(json, '\0', json_len) != NULL) {
        return OPSLET_E_JSON;
    }

    sc.s = json;
    sc.len = json_len;
    sc.pos = 0;
    sc.depth = 0;

    scan_skip_ws(&sc);
    if (sc.pos >= sc.len) {
        return OPSLET_E_JSON;
    }
    start = sc.pos;
    rc = scan_value(&sc);
    if (rc != OPSLET_OK) {
        return rc;
    }
    end_pos = sc.pos;
    scan_skip_ws(&sc);
    if (sc.pos != sc.len) {
        return OPSLET_E_JSON;
    }
    if (sc.s[start] != expected_open) {
        return OPSLET_E_INVAL;
    }

    if (out_start != NULL) {
        *out_start = start;
    }
    if (out_len != NULL) {
        *out_len = end_pos - start;
    }
    return OPSLET_OK;
}

/* =========================================================================
 * Control envelope builders
 * ========================================================================= */

static char *envelope_build_common(const char *id, const char *type_str,
                                   const char *op, int64_t ts,
                                   const char *data_json,
                                   int err_code, const char *err_msg,
                                   bool with_err, size_t *out_len) {
    opslet_jbuf_t jb;
    size_t id_len;
    size_t op_len;
    size_t data_start = 0;
    size_t data_slice_len = 0;

    if (out_len != NULL) {
        *out_len = 0;
    }
    if (id == NULL || op == NULL || type_str == NULL) {
        return NULL;
    }

    id_len = strlen(id);
    op_len = strlen(op);
    if (!opslet_id_valid(id, id_len) || !opslet_op_valid(op, op_len)) {
        return NULL;
    }

    if (with_err) {
        if (err_code <= 0) {
            return NULL;
        }
    } else if (data_json != NULL && data_json[0] != '\0') {
        if (validate_json_container(data_json, strlen(data_json), '{',
                                    &data_start, &data_slice_len) != OPSLET_OK) {
            return NULL;
        }
    }

    opslet_jbuf_init(&jb);
    (void) opslet_jbuf_append_cstr(&jb, "{\"v\":1,\"id\":");
    (void) opslet_jbuf_append_json_str(&jb, id, id_len);
    (void) opslet_jbuf_append_cstr(&jb, ",\"type\":");
    (void) opslet_jbuf_append_json_cstr(&jb, type_str);
    (void) opslet_jbuf_append_cstr(&jb, ",\"op\":");
    (void) opslet_jbuf_append_json_str(&jb, op, op_len);

    if (ts > 0) {
        (void) opslet_jbuf_append_cstr(&jb, ",\"ts\":");
        (void) opslet_jbuf_append_i64(&jb, ts);
    }

    if (with_err) {
        const char *msg = (err_msg != NULL) ? err_msg : opslet_err_name(err_code);
        (void) opslet_jbuf_append_cstr(&jb, ",\"err\":{\"code\":");
        (void) opslet_jbuf_append_i64(&jb, (int64_t) err_code);
        (void) opslet_jbuf_append_cstr(&jb, ",\"msg\":");
        (void) opslet_jbuf_append_json_cstr(&jb, msg);
        (void) opslet_jbuf_append_cstr(&jb, "}}");
    } else {
        (void) opslet_jbuf_append_cstr(&jb, ",\"data\":");
        if (data_json == NULL || data_json[0] == '\0') {
            (void) opslet_jbuf_append_cstr(&jb, "{}");
        } else {
            (void) opslet_jbuf_append_raw(&jb, data_json + data_start, data_slice_len);
        }
        (void) opslet_jbuf_append_char(&jb, '}');
    }

    return opslet_jbuf_detach(&jb, out_len);
}

char *opslet_envelope_build_req(const char *id, const char *op, int64_t ts,
                                const char *data_json, size_t *out_len) {
    return envelope_build_common(id, "req", op, ts, data_json, 0, NULL, false, out_len);
}

char *opslet_envelope_build_resp_ok(const char *id, const char *op, int64_t ts,
                                    const char *data_json, size_t *out_len) {
    return envelope_build_common(id, "resp", op, ts, data_json, 0, NULL, false, out_len);
}

char *opslet_envelope_build_resp_err(const char *id, const char *op, int64_t ts,
                                     int err_code, const char *err_msg, size_t *out_len) {
    return envelope_build_common(id, "resp", op, ts, NULL, err_code, err_msg, true, out_len);
}

char *opslet_envelope_build_event(const char *id, const char *op, int64_t ts,
                                  const char *data_json, size_t *out_len) {
    return envelope_build_common(id, "event", op, ts, data_json, 0, NULL, false, out_len);
}

void opslet_envelope_free(opslet_envelope_t *env) {
    if (env == NULL) {
        return;
    }
    free(env->_owned_data);
    memset(env, 0, sizeof(*env));
}

/* =========================================================================
 * Built-in RFC 8259 scanner JSON parsing & field extraction
 * ========================================================================= */

/* Copy a validated JSON string token (including quotes) into out_buf[0..out_cap).
 * Fast path: when no backslash escape is present, copies directly without malloc/free.
 * Slow path: falls back to json_unescape_token_alloc() to avoid duplicating UTF-16 logic. */
static int json_copy_string_token(const char *tok_buf, size_t tok_len,
                                  char *out_buf, size_t out_cap, size_t *out_len) {
    const char *inner;
    size_t inner_len;
    char *tmp = NULL;
    size_t tmp_len = 0;
    int rc;

    if (out_buf == NULL || out_cap == 0 ||
        tok_buf == NULL || tok_len < 2u ||
        tok_buf[0] != '"' || tok_buf[tok_len - 1u] != '"') {
        return OPSLET_E_INVAL;
    }

    inner = tok_buf + 1u;
    inner_len = tok_len - 2u;

    if (memchr(inner, '\\', inner_len) == NULL) {
        if (inner_len >= out_cap) {
            return OPSLET_E_OVERFLOW;
        }
        if (inner_len > 0) {
            memcpy(out_buf, inner, inner_len);
        }
        out_buf[inner_len] = '\0';
        if (out_len != NULL) {
            *out_len = inner_len;
        }
        return OPSLET_OK;
    }

    rc = json_unescape_token_alloc(tok_buf, tok_len, &tmp, &tmp_len);
    if (rc != OPSLET_OK) {
        return rc;
    }
    if (tmp_len >= out_cap) {
        free(tmp);
        return OPSLET_E_OVERFLOW;
    }
    memcpy(out_buf, tmp, tmp_len + 1u);
    free(tmp);
    if (out_len != NULL) {
        *out_len = tmp_len;
    }
    return OPSLET_OK;
}

/* Scan a JSON object for target_key at the top level of obj[0..obj_len).
 * Continues through all keys so duplicate keys follow RFC 8259 last-wins
 * semantics while still validating the full object syntax. */
static int scan_find_field(const char *obj, size_t obj_len, const char *target_key,
                           const char **out_val, size_t *out_val_len) {
    json_scanner_t sc;
    size_t target_len;
    bool found = false;
    const char *found_val = NULL;
    size_t found_len = 0u;

    if (obj == NULL || obj_len < 2u || obj[0] != '{' || target_key == NULL ||
        out_val == NULL || out_val_len == NULL) {
        return OPSLET_E_INVAL;
    }

    target_len = strlen(target_key);
    sc.s = obj;
    sc.len = obj_len;
    sc.pos = 1u;
    sc.depth = 1;

    scan_skip_ws(&sc);
    if (sc.pos < sc.len && sc.s[sc.pos] == '}') {
        return OPSLET_E_NOT_FOUND;
    }

    for (;;) {
        size_t key_start;
        size_t key_len;
        size_t val_start;
        size_t val_len;
        bool matched = false;
        int rc;

        scan_skip_ws(&sc);
        key_start = sc.pos;
        rc = scan_string(&sc);
        if (rc != OPSLET_OK) {
            return rc;
        }
        key_len = sc.pos - key_start;

        scan_skip_ws(&sc);
        if (sc.pos >= sc.len || sc.s[sc.pos] != ':') {
            return OPSLET_E_JSON;
        }
        sc.pos++;
        scan_skip_ws(&sc);

        val_start = sc.pos;
        rc = scan_value(&sc);
        if (rc != OPSLET_OK) {
            return rc;
        }
        val_len = sc.pos - val_start;

        if (key_len >= 2u &&
            memchr(obj + key_start + 1u, '\\', key_len - 2u) == NULL) {
            if (key_len - 2u == target_len &&
                memcmp(obj + key_start + 1u, target_key, target_len) == 0) {
                matched = true;
            }
        } else {
            char *unesc = NULL;
            size_t unesc_len = 0;
            rc = json_unescape_token_alloc(obj + key_start, key_len, &unesc, &unesc_len);
            if (rc != OPSLET_OK) {
                return rc;
            }
            if (unesc_len == target_len && memcmp(unesc, target_key, target_len) == 0) {
                matched = true;
            }
            free(unesc);
        }

        if (matched) {
            found = true;
            found_val = obj + val_start;
            found_len = val_len;
        }

        scan_skip_ws(&sc);
        if (sc.pos < sc.len && sc.s[sc.pos] == ',') {
            sc.pos++;
            continue;
        }
        break;
    }

    if (found) {
        *out_val = found_val;
        *out_val_len = found_len;
        return OPSLET_OK;
    }
    return OPSLET_E_NOT_FOUND;
}

static int scan_iter_str_map(const char *obj, size_t obj_len,
                             opslet_json_kv_cb cb, void *user_data) {
    json_scanner_t sc;

    if (obj == NULL || obj_len < 2u || obj[0] != '{' || cb == NULL) {
        return OPSLET_E_INVAL;
    }

    sc.s = obj;
    sc.len = obj_len;
    sc.pos = 1u;
    sc.depth = 1;

    scan_skip_ws(&sc);
    if (sc.pos < sc.len && sc.s[sc.pos] == '}') {
        return OPSLET_OK;
    }

    for (;;) {
        size_t key_start;
        size_t key_len;
        size_t val_start;
        size_t val_len;
        char *k = NULL;
        char *v = NULL;
        int rc;

        scan_skip_ws(&sc);
        key_start = sc.pos;
        rc = scan_string(&sc);
        if (rc != OPSLET_OK) {
            return rc;
        }
        key_len = sc.pos - key_start;

        scan_skip_ws(&sc);
        if (sc.pos >= sc.len || sc.s[sc.pos] != ':') {
            return OPSLET_E_JSON;
        }
        sc.pos++;
        scan_skip_ws(&sc);

        val_start = sc.pos;
        rc = scan_value(&sc);
        if (rc != OPSLET_OK) {
            return rc;
        }
        val_len = sc.pos - val_start;

        if (val_len < 2u || obj[val_start] != '"' || obj[val_start + val_len - 1u] != '"') {
            return OPSLET_E_INVAL;
        }

        rc = json_unescape_token_alloc(obj + key_start, key_len, &k, NULL);
        if (rc != OPSLET_OK) {
            return rc;
        }
        rc = json_unescape_token_alloc(obj + val_start, val_len, &v, NULL);
        if (rc != OPSLET_OK) {
            free(k);
            return rc;
        }

        rc = cb(k, v, user_data);
        free(k);
        free(v);
        if (rc != 0) {
            return rc;
        }

        scan_skip_ws(&sc);
        if (sc.pos < sc.len && sc.s[sc.pos] == ',') {
            sc.pos++;
            continue;
        }
        break;
    }

    return OPSLET_OK;
}

static int scan_iter_array(const char *arr, size_t arr_len,
                           opslet_json_elem_cb cb, void *user_data) {
    json_scanner_t sc;
    size_t idx = 0;

    if (arr == NULL || arr_len < 2u || arr[0] != '[' || cb == NULL) {
        return OPSLET_E_INVAL;
    }

    sc.s = arr;
    sc.len = arr_len;
    sc.pos = 1u;
    sc.depth = 1;

    scan_skip_ws(&sc);
    if (sc.pos < sc.len && sc.s[sc.pos] == ']') {
        return OPSLET_OK;
    }

    for (;;) {
        size_t elem_start;
        size_t elem_len;
        int rc;

        scan_skip_ws(&sc);
        elem_start = sc.pos;
        rc = scan_value(&sc);
        if (rc != OPSLET_OK) {
            return rc;
        }
        elem_len = sc.pos - elem_start;

        rc = cb(arr + elem_start, elem_len, idx, user_data);
        if (rc != 0) {
            return rc;
        }
        idx++;

        scan_skip_ws(&sc);
        if (sc.pos < sc.len && sc.s[sc.pos] == ',') {
            sc.pos++;
            continue;
        }
        break;
    }

    return OPSLET_OK;
}

/* Parse and validate a v1 JSON control envelope ("req", "resp", or "event").
 * Copies the nested "data" object slice into an owned heap buffer so the
 * caller may release the raw transport packet immediately. */
int opslet_envelope_parse(const char *json, size_t json_len, opslet_envelope_t *out_env) {
    size_t root_start = 0;
    size_t root_len = 0;
    const char *root;
    const char *tok = NULL;
    size_t tok_len = 0;
    size_t str_len = 0;
    int64_t iv = 0;
    int rc;

    if (out_env == NULL) {
        return OPSLET_E_INVAL;
    }
    memset(out_env, 0, sizeof(*out_env));

    rc = validate_json_container(json, json_len, '{', &root_start, &root_len);
    if (rc != OPSLET_OK) {
        return rc;
    }
    root = json + root_start;

    /* v (required, == 1) */
    rc = scan_find_field(root, root_len, "v", &tok, &tok_len);
    if (rc != OPSLET_OK) {
        if (rc != OPSLET_E_NOMEM) {
            rc = OPSLET_E_INVAL;
        }
        goto fail;
    }
    if (parse_i64_token(tok, tok_len, &iv) != OPSLET_OK) {
        rc = OPSLET_E_INVAL;
        goto fail;
    }
    if (iv != OPSLET_PROTO_VER) {
        rc = OPSLET_E_VERSION;
        goto fail;
    }
    out_env->v = (int) iv;

    /* id (required, 1..63 printable ASCII) */
    rc = scan_find_field(root, root_len, "id", &tok, &tok_len);
    if (rc != OPSLET_OK) {
        if (rc != OPSLET_E_NOMEM) {
            rc = OPSLET_E_INVAL;
        }
        goto fail;
    }
    rc = json_copy_string_token(tok, tok_len, out_env->id, sizeof(out_env->id), &str_len);
    if (rc != OPSLET_OK) {
        if (rc != OPSLET_E_NOMEM) {
            rc = OPSLET_E_INVAL;
        }
        goto fail;
    }
    if (!opslet_id_valid(out_env->id, str_len)) {
        rc = OPSLET_E_INVAL;
        goto fail;
    }

    /* type (required, "req" | "resp" | "event") */
    rc = scan_find_field(root, root_len, "type", &tok, &tok_len);
    if (rc != OPSLET_OK) {
        if (rc != OPSLET_E_NOMEM) {
            rc = OPSLET_E_INVAL;
        }
        goto fail;
    }
    rc = json_copy_string_token(tok, tok_len, out_env->type, sizeof(out_env->type), &str_len);
    if (rc != OPSLET_OK) {
        if (rc != OPSLET_E_NOMEM) {
            rc = OPSLET_E_INVAL;
        }
        goto fail;
    }
    if (!is_valid_envelope_type(out_env->type, str_len)) {
        rc = OPSLET_E_INVAL;
        goto fail;
    }

    /* op (required, <domain>.<action>) */
    rc = scan_find_field(root, root_len, "op", &tok, &tok_len);
    if (rc != OPSLET_OK) {
        if (rc != OPSLET_E_NOMEM) {
            rc = OPSLET_E_INVAL;
        }
        goto fail;
    }
    rc = json_copy_string_token(tok, tok_len, out_env->op, sizeof(out_env->op), &str_len);
    if (rc != OPSLET_OK) {
        if (rc != OPSLET_E_NOMEM) {
            rc = OPSLET_E_INVAL;
        }
        goto fail;
    }
    if (!opslet_op_valid(out_env->op, str_len)) {
        rc = OPSLET_E_INVAL;
        goto fail;
    }

    /* ts (optional int64) */
    rc = scan_find_field(root, root_len, "ts", &tok, &tok_len);
    if (rc == OPSLET_OK && !tok_is_null(tok, tok_len)) {
        if (parse_i64_token(tok, tok_len, &iv) != OPSLET_OK) {
            rc = OPSLET_E_INVAL;
            goto fail;
        }
        out_env->ts = iv;
        out_env->has_ts = true;
    } else if (rc != OPSLET_OK && rc != OPSLET_E_NOT_FOUND) {
        goto fail;
    }

    /* err (optional, only valid on type="resp") */
    rc = scan_find_field(root, root_len, "err", &tok, &tok_len);
    if (rc == OPSLET_OK && !tok_is_null(tok, tok_len)) {
        const char *code_tok = NULL;
        size_t code_len = 0;
        const char *msg_tok = NULL;
        size_t msg_len = 0;
        int64_t code_val = 0;

        if (strcmp(out_env->type, "resp") != 0 || tok_len < 2u || tok[0] != '{') {
            rc = OPSLET_E_INVAL;
            goto fail;
        }
        rc = scan_find_field(tok, tok_len, "code", &code_tok, &code_len);
        if (rc != OPSLET_OK) {
            if (rc != OPSLET_E_NOMEM) {
                rc = OPSLET_E_INVAL;
            }
            goto fail;
        }
        if (parse_i64_token(code_tok, code_len, &code_val) != OPSLET_OK ||
            code_val <= 0 || code_val > INT_MAX) {
            rc = OPSLET_E_INVAL;
            goto fail;
        }
        rc = scan_find_field(tok, tok_len, "msg", &msg_tok, &msg_len);
        if (rc != OPSLET_OK) {
            if (rc != OPSLET_E_NOMEM) {
                rc = OPSLET_E_INVAL;
            }
            goto fail;
        }
        if (msg_len < 2u || msg_tok[0] != '"' || msg_tok[msg_len - 1u] != '"') {
            rc = OPSLET_E_INVAL;
            goto fail;
        }
        if (memchr(msg_tok + 1u, '\\', msg_len - 2u) == NULL) {
            copy_err_msg_trunc(out_env->err_msg, msg_tok + 1u, msg_len - 2u);
        } else {
            char *unesc_msg = NULL;
            size_t unesc_len = 0;
            rc = json_unescape_token_alloc(msg_tok, msg_len, &unesc_msg, &unesc_len);
            if (rc != OPSLET_OK) {
                if (rc != OPSLET_E_NOMEM) {
                    rc = OPSLET_E_INVAL;
                }
                goto fail;
            }
            copy_err_msg_trunc(out_env->err_msg, unesc_msg, unesc_len);
            free(unesc_msg);
        }
        out_env->err_code = (int) code_val;
        out_env->has_err = true;
    } else if (rc != OPSLET_OK && rc != OPSLET_E_NOT_FOUND) {
        goto fail;
    }

    /* data (optional object; mutually exclusive with err on resp) */
    rc = scan_find_field(root, root_len, "data", &tok, &tok_len);
    if (rc == OPSLET_OK && !tok_is_null(tok, tok_len)) {
        char *copy;
        if (out_env->has_err || tok_len < 2u || tok[0] != '{') {
            rc = OPSLET_E_INVAL;
            goto fail;
        }
        copy = (char *) malloc(tok_len + 1u);
        if (copy == NULL) {
            rc = OPSLET_E_NOMEM;
            goto fail;
        }
        memcpy(copy, tok, tok_len);
        copy[tok_len] = '\0';
        out_env->_owned_data = copy;
        out_env->raw_data_json = copy;
        out_env->raw_data_len = tok_len;
    } else if (rc != OPSLET_OK && rc != OPSLET_E_NOT_FOUND) {
        goto fail;
    }

    return OPSLET_OK;

fail:
    opslet_envelope_free(out_env);
    return rc;
}

int opslet_json_get_str(const char *json, size_t json_len, const char *key,
                        char *out_buf, size_t out_cap) {
    size_t start = 0;
    size_t slice_len = 0;
    const char *tok = NULL;
    size_t tok_len = 0;
    int rc;

    if (key == NULL || out_buf == NULL || out_cap == 0) {
        return OPSLET_E_INVAL;
    }
    rc = validate_json_container(json, json_len, '{', &start, &slice_len);
    if (rc != OPSLET_OK) {
        return rc;
    }
    rc = scan_find_field(json + start, slice_len, key, &tok, &tok_len);
    if (rc != OPSLET_OK) {
        return rc;
    }
    if (tok_is_null(tok, tok_len)) {
        return OPSLET_E_NOT_FOUND;
    }
    return json_copy_string_token(tok, tok_len, out_buf, out_cap, NULL);
}

int opslet_json_get_str_alloc(const char *json, size_t json_len, const char *key,
                              char **out_str, size_t *out_len) {
    size_t start = 0;
    size_t slice_len = 0;
    const char *tok = NULL;
    size_t tok_len = 0;
    int rc;

    if (key == NULL || out_str == NULL) {
        return OPSLET_E_INVAL;
    }
    *out_str = NULL;
    if (out_len != NULL) {
        *out_len = 0;
    }

    rc = validate_json_container(json, json_len, '{', &start, &slice_len);
    if (rc != OPSLET_OK) {
        return rc;
    }
    rc = scan_find_field(json + start, slice_len, key, &tok, &tok_len);
    if (rc != OPSLET_OK) {
        return rc;
    }
    if (tok_is_null(tok, tok_len)) {
        return OPSLET_E_NOT_FOUND;
    }
    return json_unescape_token_alloc(tok, tok_len, out_str, out_len);
}

int opslet_json_get_i64(const char *json, size_t json_len, const char *key,
                        int64_t *out_val) {
    size_t start = 0;
    size_t slice_len = 0;
    const char *tok = NULL;
    size_t tok_len = 0;
    int rc;

    if (key == NULL || out_val == NULL) {
        return OPSLET_E_INVAL;
    }
    rc = validate_json_container(json, json_len, '{', &start, &slice_len);
    if (rc != OPSLET_OK) {
        return rc;
    }
    rc = scan_find_field(json + start, slice_len, key, &tok, &tok_len);
    if (rc != OPSLET_OK) {
        return rc;
    }
    if (tok_is_null(tok, tok_len)) {
        return OPSLET_E_NOT_FOUND;
    }
    return parse_i64_token(tok, tok_len, out_val);
}

int opslet_json_get_u64(const char *json, size_t json_len, const char *key,
                        uint64_t *out_val) {
    size_t start = 0;
    size_t slice_len = 0;
    const char *tok = NULL;
    size_t tok_len = 0;
    int rc;

    if (key == NULL || out_val == NULL) {
        return OPSLET_E_INVAL;
    }
    rc = validate_json_container(json, json_len, '{', &start, &slice_len);
    if (rc != OPSLET_OK) {
        return rc;
    }
    rc = scan_find_field(json + start, slice_len, key, &tok, &tok_len);
    if (rc != OPSLET_OK) {
        return rc;
    }
    if (tok_is_null(tok, tok_len)) {
        return OPSLET_E_NOT_FOUND;
    }
    return parse_u64_token(tok, tok_len, out_val);
}

int opslet_json_get_bool(const char *json, size_t json_len, const char *key,
                         bool *out_val) {
    size_t start = 0;
    size_t slice_len = 0;
    const char *tok = NULL;
    size_t tok_len = 0;
    int rc;

    if (key == NULL || out_val == NULL) {
        return OPSLET_E_INVAL;
    }
    rc = validate_json_container(json, json_len, '{', &start, &slice_len);
    if (rc != OPSLET_OK) {
        return rc;
    }
    rc = scan_find_field(json + start, slice_len, key, &tok, &tok_len);
    if (rc != OPSLET_OK) {
        return rc;
    }
    if (tok_is_null(tok, tok_len)) {
        return OPSLET_E_NOT_FOUND;
    }
    if (tok_len == 4u && memcmp(tok, "true", 4u) == 0) {
        *out_val = true;
        return OPSLET_OK;
    }
    if (tok_len == 5u && memcmp(tok, "false", 5u) == 0) {
        *out_val = false;
        return OPSLET_OK;
    }
    return OPSLET_E_INVAL;
}

int opslet_json_get_obj(const char *json, size_t json_len, const char *key,
                        const char **out_obj, size_t *out_len) {
    size_t start = 0;
    size_t slice_len = 0;
    const char *tok = NULL;
    size_t tok_len = 0;
    int rc;

    if (key == NULL || out_obj == NULL || out_len == NULL) {
        return OPSLET_E_INVAL;
    }
    rc = validate_json_container(json, json_len, '{', &start, &slice_len);
    if (rc != OPSLET_OK) {
        return rc;
    }
    rc = scan_find_field(json + start, slice_len, key, &tok, &tok_len);
    if (rc != OPSLET_OK) {
        return rc;
    }
    if (tok_is_null(tok, tok_len)) {
        return OPSLET_E_NOT_FOUND;
    }
    if (tok_len < 2u || tok[0] != '{') {
        return OPSLET_E_INVAL;
    }
    *out_obj = tok;
    *out_len = tok_len;
    return OPSLET_OK;
}

int opslet_json_iter_str_map(const char *json, size_t json_len,
                             const char *obj_key,
                             opslet_json_kv_cb cb, void *user_data) {
    size_t start = 0;
    size_t slice_len = 0;
    const char *target;
    size_t target_len;
    int rc;

    if (cb == NULL) {
        return OPSLET_E_INVAL;
    }
    rc = validate_json_container(json, json_len, '{', &start, &slice_len);
    if (rc != OPSLET_OK) {
        return rc;
    }

    if (obj_key != NULL) {
        rc = scan_find_field(json + start, slice_len, obj_key, &target, &target_len);
        if (rc != OPSLET_OK) {
            return rc;
        }
        if (tok_is_null(target, target_len)) {
            return OPSLET_E_NOT_FOUND;
        }
        if (target_len < 2u || target[0] != '{') {
            return OPSLET_E_INVAL;
        }
    } else {
        target = json + start;
        target_len = slice_len;
    }

    return scan_iter_str_map(target, target_len, cb, user_data);
}

int opslet_json_iter_array(const char *json, size_t json_len,
                           const char *arr_key,
                           opslet_json_elem_cb cb, void *user_data) {
    size_t start = 0;
    size_t slice_len = 0;
    const char *target = NULL;
    size_t target_len = 0;
    int rc;

    if (cb == NULL) {
        return OPSLET_E_INVAL;
    }

    if (arr_key != NULL) {
        rc = validate_json_container(json, json_len, '{', &start, &slice_len);
        if (rc != OPSLET_OK) {
            return rc;
        }
        rc = scan_find_field(json + start, slice_len, arr_key, &target, &target_len);
        if (rc != OPSLET_OK) {
            return rc;
        }
        if (tok_is_null(target, target_len)) {
            return OPSLET_E_NOT_FOUND;
        }
        if (target_len < 2u || target[0] != '[') {
            return OPSLET_E_INVAL;
        }
    } else {
        rc = validate_json_container(json, json_len, '[', &start, &slice_len);
        if (rc != OPSLET_OK) {
            return rc;
        }
        target = json + start;
        target_len = slice_len;
    }

    return scan_iter_array(target, target_len, cb, user_data);
}

/* Shared integer narrowing helpers */

int opslet_json_get_int(const char *json, size_t json_len, const char *key,
                        int *out_val) {
    int64_t v = 0;
    int rc;

    if (out_val == NULL) {
        return OPSLET_E_INVAL;
    }
    rc = opslet_json_get_i64(json, json_len, key, &v);
    if (rc != OPSLET_OK) {
        return rc;
    }
    if (v < (int64_t) INT_MIN || v > (int64_t) INT_MAX) {
        return OPSLET_E_OVERFLOW;
    }
    *out_val = (int) v;
    return OPSLET_OK;
}

int opslet_json_get_u32(const char *json, size_t json_len, const char *key,
                        uint32_t *out_val) {
    uint64_t v = 0;
    int rc;

    if (out_val == NULL) {
        return OPSLET_E_INVAL;
    }
    rc = opslet_json_get_u64(json, json_len, key, &v);
    if (rc != OPSLET_OK) {
        return rc;
    }
    if (v > (uint64_t) UINT32_MAX) {
        return OPSLET_E_OVERFLOW;
    }
    *out_val = (uint32_t) v;
    return OPSLET_OK;
}

/* =========================================================================
 * Constant-time token comparison
 * ========================================================================= */

/* Fixed-length SHA-256 constant-time comparison so neither token length
 * nor byte differences leak via comparison loop iteration count. */
bool opslet_token_equal(const char *provided, size_t provided_len,
                        const char *expected, size_t expected_len) {
    uint8_t ha[OPSLET_SEC_SHA256_SIZE];
    uint8_t hb[OPSLET_SEC_SHA256_SIZE];
    unsigned eq;
    unsigned same_len;

    if (provided == NULL || expected == NULL || expected_len == 0) {
        return false;
    }

    opslet_sec_sha256_bytes(provided, provided_len, ha);
    opslet_sec_sha256_bytes(expected, expected_len, hb);
    eq = opslet_sec_ct_equal(ha, hb, sizeof(ha)) ? 1u : 0u;
    same_len = (provided_len == expected_len) ? 1u : 0u;
    opslet_sec_wipe(ha, sizeof(ha));
    opslet_sec_wipe(hb, sizeof(hb));
    return (eq & same_len) != 0u;
}

bool opslet_token_equal_cstr(const char *provided, const char *expected) {
    if (provided == NULL || expected == NULL) {
        return false;
    }
    return opslet_token_equal(provided, strlen(provided), expected, strlen(expected));
}
