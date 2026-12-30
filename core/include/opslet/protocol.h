/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_PROTOCOL_H
#define OPSLET_PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Protocol constants & wire limits
 * ========================================================================= */

#define OPSLET_PROTO_VER          1
#define OPSLET_FRAME_MAGIC        0x4Fu
#define OPSLET_FRAME_HDR_SIZE     16u
#define OPSLET_MAX_FRAME_PAYLOAD  65536u

#define OPSLET_MAX_ID_LEN         63u
#define OPSLET_MAX_TYPE_LEN       7u
#define OPSLET_MAX_OP_LEN         31u
#define OPSLET_MAX_ERR_MSG_LEN    127u

/* Return codes for protocol codec & helper APIs (0 = success, <0 = error) */
typedef enum {
    OPSLET_OK          =  0,
    OPSLET_E_INVAL     = -1,
    OPSLET_E_TRUNCATED = -2,
    OPSLET_E_OVERFLOW  = -3,
    OPSLET_E_MAGIC     = -4,
    OPSLET_E_VERSION   = -5,
    OPSLET_E_KIND      = -6,
    OPSLET_E_FLAGS     = -7,
    OPSLET_E_JSON      = -8,
    OPSLET_E_NOMEM     = -9,
    OPSLET_E_NOT_FOUND = -10,
} opslet_proto_rc_t;

/* Binary stream frame flags (low 4 bits of byte 1) */
enum {
    OPSLET_FLAG_EOF  = 0x01,
    OPSLET_FLAG_ACK  = 0x02,
    OPSLET_FLAG_ERR  = 0x04,
    OPSLET_FLAG_MASK = (OPSLET_FLAG_EOF | OPSLET_FLAG_ACK | OPSLET_FLAG_ERR),
};

/* Binary stream frame kinds (byte 2) */
typedef enum {
    OPSLET_KIND_STDOUT     = 0x01,
    OPSLET_KIND_STDERR     = 0x02,
    OPSLET_KIND_STDIN      = 0x03,
    OPSLET_KIND_FILE_CHUNK = 0x04,
    OPSLET_KIND_FILE_ACK   = 0x05,
} opslet_stream_kind_t;

/* Standard control-plane error codes (spec section 3.2) */
typedef enum {
    OPSLET_ERR_OK                = 0,
    OPSLET_ERR_BAD_REQUEST       = 4000,
    OPSLET_ERR_UNAUTHORIZED      = 4001,
    OPSLET_ERR_FORBIDDEN         = 4003,
    OPSLET_ERR_NOT_FOUND         = 4004,
    OPSLET_ERR_TIMEOUT           = 4008,
    OPSLET_ERR_CONFLICT          = 4009,
    OPSLET_ERR_BUSY              = 4029,
    OPSLET_ERR_CHECKSUM_MISMATCH = 4220,
    OPSLET_ERR_INTERNAL_ERROR    = 5000,
    OPSLET_ERR_NOT_SUPPORTED     = 5001,
} opslet_err_code_t;

/* Return canonical symbolic name for a standard error code (or "UNKNOWN") */
const char *opslet_err_name(int err_code);

/* =========================================================================
 * Alignment-safe big-endian & payload discrimination helpers
 * ========================================================================= */

static inline void opslet_put_u32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) ((v >> 24) & 0xFFu);
    p[1] = (uint8_t) ((v >> 16) & 0xFFu);
    p[2] = (uint8_t) ((v >> 8) & 0xFFu);
    p[3] = (uint8_t) (v & 0xFFu);
}

static inline uint32_t opslet_get_u32be(const uint8_t *p) {
    return ((uint32_t) p[0] << 24) |
           ((uint32_t) p[1] << 16) |
           ((uint32_t) p[2] << 8)  |
           (uint32_t) p[3];
}

static inline bool opslet_stream_kind_valid(uint8_t kind) {
    return kind >= (uint8_t) OPSLET_KIND_STDOUT &&
           kind <= (uint8_t) OPSLET_KIND_FILE_ACK;
}

static inline bool opslet_is_binary_frame(const uint8_t *buf, size_t len) {
    return buf != NULL && len > 0 && buf[0] == (uint8_t) OPSLET_FRAME_MAGIC;
}

static inline bool opslet_is_json_envelope(const uint8_t *buf, size_t len) {
    size_t i = 0;
    if (buf == NULL) {
        return false;
    }
    while (i < len &&
           (buf[i] == (uint8_t) ' ' || buf[i] == (uint8_t) '\t' ||
            buf[i] == (uint8_t) '\n' || buf[i] == (uint8_t) '\r')) {
        i++;
    }
    return i < len && buf[i] == (uint8_t) '{';
}

/* =========================================================================
 * 16-byte binary stream frame codec
 * ========================================================================= */

typedef struct {
    uint8_t  ver;
    uint8_t  flags;
    uint8_t  kind;
    uint32_t stream_id;
    uint32_t seq;
    uint32_t len;
} opslet_frame_hdr_t;

typedef struct {
    opslet_frame_hdr_t hdr;
    const uint8_t     *payload; /* NULL when hdr.len == 0 */
} opslet_frame_view_t;

/* Encode/decode 16B binary stream frame header (0 on success, <0 on invalid header) */
int opslet_frame_encode_hdr(const opslet_frame_hdr_t *hdr,
                            uint8_t out_buf[OPSLET_FRAME_HDR_SIZE]);
int opslet_frame_decode_hdr(const uint8_t *buf, size_t buf_len,
                            opslet_frame_hdr_t *out_hdr);

/* Encode a full binary frame (16B header + payload) into out_buf */
int opslet_frame_encode(const opslet_frame_hdr_t *hdr, const void *payload,
                        uint8_t *out_buf, size_t out_cap, size_t *out_written);

/* Decode exactly one complete binary frame (rejects truncated or trailing bytes) */
int opslet_frame_decode_one(const uint8_t *buf, size_t buf_len,
                            opslet_frame_view_t *out_frame);

/* Iteratively decode concatenated binary frames (e.g. POST /v1/agent/frames).
 * Returns:
 *   1  : decoded next frame into out_frame and advanced *io_offset
 *   0  : reached end of buffer (*io_offset == buf_len)
 *  <0  : malformed header, unknown flags/kind, overflow, or truncated trailing frame */
int opslet_frame_decode_next(const uint8_t *buf, size_t buf_len,
                             size_t *io_offset, opslet_frame_view_t *out_frame);

/* =========================================================================
 * JSON control envelope codec (built-in RFC 8259 scanner)
 * ========================================================================= */

typedef struct {
    int         v;
    char        id[64];
    char        type[8];       /* "req" | "resp" | "event" */
    char        op[32];
    int64_t     ts;            /* Optional Unix timestamp in ms (0 if absent) */
    bool        has_ts;
    int         err_code;      /* 0 when no error */
    char        err_msg[128];
    bool        has_err;
    const char *raw_data_json; /* Owned NUL-terminated copy of data object JSON, or NULL */
    size_t      raw_data_len;
    char       *_owned_data;   /* Internal ownership pointer; release via opslet_envelope_free */
} opslet_envelope_t;

bool opslet_id_valid(const char *id, size_t len);
bool opslet_op_valid(const char *op, size_t len);

/* Parse and validate a JSON control envelope. Caller must call opslet_envelope_free(). */
int  opslet_envelope_parse(const char *json, size_t json_len, opslet_envelope_t *out_env);
void opslet_envelope_free(opslet_envelope_t *env);

/* Build JSON control envelopes. Returned string is heap-allocated (release with free()).
 * Pass ts <= 0 to omit "ts". Pass data_json == NULL for empty object "{}". */
char *opslet_envelope_build_req(const char *id, const char *op, int64_t ts,
                                const char *data_json, size_t *out_len);
char *opslet_envelope_build_resp_ok(const char *id, const char *op, int64_t ts,
                                    const char *data_json, size_t *out_len);
char *opslet_envelope_build_resp_err(const char *id, const char *op, int64_t ts,
                                     int err_code, const char *err_msg, size_t *out_len);
char *opslet_envelope_build_event(const char *id, const char *op, int64_t ts,
                                  const char *data_json, size_t *out_len);

/* =========================================================================
 * Lightweight JSON string escaping & dynamic JSON builder buffer
 * ========================================================================= */

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
    int    err; /* 0 on success, <0 on OOM/overflow */
} opslet_jbuf_t;

void  opslet_jbuf_init(opslet_jbuf_t *jb);
void  opslet_jbuf_free(opslet_jbuf_t *jb);
char *opslet_jbuf_detach(opslet_jbuf_t *jb, size_t *out_len);

int opslet_jbuf_append_raw(opslet_jbuf_t *jb, const char *s, size_t len);
int opslet_jbuf_append_cstr(opslet_jbuf_t *jb, const char *s);
int opslet_jbuf_append_char(opslet_jbuf_t *jb, char c);
int opslet_jbuf_append_json_str(opslet_jbuf_t *jb, const char *s, size_t len);
int opslet_jbuf_append_json_cstr(opslet_jbuf_t *jb, const char *s);
/* Append arbitrary raw bytes as a valid UTF-8, NUL-free JSON string (with quotes).
 * Replaces NUL (0x00) and invalid/truncated RFC 3629 UTF-8 byte sequences with
 * U+FFFD (\xEF\xBF\xBD) while preserving valid UTF-8 and standard JSON escapes. */
int opslet_jbuf_append_json_sanitized_bytes(opslet_jbuf_t *jb,
                                            const char *s, size_t len);
int opslet_jbuf_append_i64(opslet_jbuf_t *jb, int64_t v);
int opslet_jbuf_append_u64(opslet_jbuf_t *jb, uint64_t v);
int opslet_jbuf_append_bool(opslet_jbuf_t *jb, bool v);

/* Escape src[0..src_len) as JSON string content (without surrounding quotes).
 * Always NUL-terminates out_buf when out_cap > 0. Returns 0 on success,
 * OPSLET_E_OVERFLOW if out_cap is insufficient (setting *out_len to required length). */
int opslet_json_escape_str(const char *src, size_t src_len,
                           char *out_buf, size_t out_cap, size_t *out_len);

/* =========================================================================
 * JSON object field extraction & iteration helpers
 * ========================================================================= */

int opslet_json_get_str(const char *json, size_t json_len, const char *key,
                        char *out_buf, size_t out_cap);
int opslet_json_get_str_alloc(const char *json, size_t json_len, const char *key,
                              char **out_str, size_t *out_len);
int opslet_json_get_i64(const char *json, size_t json_len, const char *key,
                        int64_t *out_val);
int opslet_json_get_u64(const char *json, size_t json_len, const char *key,
                        uint64_t *out_val);
int opslet_json_get_int(const char *json, size_t json_len, const char *key,
                        int *out_val);
int opslet_json_get_u32(const char *json, size_t json_len, const char *key,
                        uint32_t *out_val);
int opslet_json_get_bool(const char *json, size_t json_len, const char *key,
                         bool *out_val);
int opslet_json_get_obj(const char *json, size_t json_len, const char *key,
                        const char **out_obj, size_t *out_len);

/* Callback for iterating string:string JSON object entries (return 0 to continue) */
typedef int (*opslet_json_kv_cb)(const char *key, const char *val, void *user_data);

/* Iterate over string:string map at object field obj_key (or root object if obj_key == NULL).
 * Returns 0 on success, OPSLET_E_NOT_FOUND if obj_key is absent/null, <0 on error,
 * or the first non-zero value returned by cb. */
int opslet_json_iter_str_map(const char *json, size_t json_len,
                             const char *obj_key,
                             opslet_json_kv_cb cb, void *user_data);

/* Callback for iterating JSON array elements as raw JSON slices (return 0 to continue) */
typedef int (*opslet_json_elem_cb)(const char *elem_json, size_t elem_len,
                                   size_t idx, void *user_data);

/* Iterate over array at object field arr_key (or root array if arr_key == NULL).
 * Returns 0 on success, OPSLET_E_NOT_FOUND if arr_key is absent/null, <0 on error,
 * or the first non-zero value returned by cb. */
int opslet_json_iter_array(const char *json, size_t json_len,
                           const char *arr_key,
                           opslet_json_elem_cb cb, void *user_data);

/* =========================================================================
 * Constant-time authentication token comparison
 * ========================================================================= */

bool opslet_token_equal(const char *provided, size_t provided_len,
                        const char *expected, size_t expected_len);
bool opslet_token_equal_cstr(const char *provided, const char *expected);

#ifdef __cplusplus
}
#endif

#endif /* OPSLET_PROTOCOL_H */
