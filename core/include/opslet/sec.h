/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#ifndef OPSLET_SEC_H
#define OPSLET_SEC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "opslet/mg.h"

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Constants
 * ========================================================================= */

#define OPSLET_SEC_SHA256_SIZE          32u
#define OPSLET_SEC_HMAC_SIZE            32u
#define OPSLET_SEC_MAC_SIZE             16u
#define OPSLET_SEC_NONCE_SIZE           16u
#define OPSLET_SEC_AEAD_NONCE_SIZE      12u
#define OPSLET_SEC_CHACHA20_BLOCK_SIZE  64u
#define OPSLET_SEC_KEY_SIZE             32u

#define OPSLET_SEC_HDR_SIZE             20u
#define OPSLET_SEC_OVERHEAD             (OPSLET_SEC_HDR_SIZE + OPSLET_SEC_MAC_SIZE) /* 36 bytes */
#define OPSLET_SEC_STATUS_MIN_SIZE      (OPSLET_SEC_OVERHEAD + 1u) /* 37 bytes */
#define OPSLET_SEC_STATUS_MAX_SIZE      1024u
#define OPSLET_SEC_MAGIC0               0x4Fu /* 'O' */
#define OPSLET_SEC_MAGIC1               0x53u /* 'S' */
#define OPSLET_SEC_VER_ALG              0x11u /* ver=1, alg=1 (HMAC-SHA256-128) */
#define OPSLET_SEC_VER_ALG_AEAD         0x12u /* ver=1, alg=2 (ChaCha20-Poly1305) */

#define OPSLET_SEC_EMPTY_SHA256_HEX     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
#define OPSLET_SEC_HTTP_SCHEME          "OPSLET-HMAC-SHA256"
#define OPSLET_SEC_HTTP_SCHEME_LEN      18u
#define OPSLET_SEC_HTTP_SCHEME_ENC      "OPSLET-HMAC-SHA256-ENC"
#define OPSLET_SEC_HTTP_SCHEME_ENC_LEN  22u

#define OPSLET_SEC_HTTP_WINDOW_MS       300000ULL  /* +/- 5 minutes */
#define OPSLET_SEC_NONCE_TTL_MS         600000ULL  /* 10 minutes */
#define OPSLET_SEC_PENDING_TTL_MS       15000ULL   /* 15 seconds */
#define OPSLET_SEC_HANDSHAKE_TIMEOUT_MS 5000ULL    /* 5 seconds */
#define OPSLET_SEC_REKEY_SEQ            (1ULL << 63)

#define OPSLET_SEC_MAX_NODE_ID_LEN        127u
#define OPSLET_SEC_MAX_CTRL_ID_LEN        64u
#define OPSLET_SEC_MAX_MQTT_PREFIX_LEN    127u
#define OPSLET_SEC_MAX_MQTT_CLIENT_ID_LEN 262u
#define OPSLET_SEC_RESET_PKT_SIZE       (OPSLET_SEC_OVERHEAD + OPSLET_SEC_NONCE_SIZE) /* 52 bytes */
#define OPSLET_SEC_NONCE_CACHE_CAP      2048u
#define OPSLET_SEC_NONCE_FLOOR_CAP      128u
#define OPSLET_SEC_PENDING_CAP          4u
#define OPSLET_SEC_SEEN_INIT_CAP        32u

/* Security record types (low 3 bits of flags; high 5 bits must be 0) */
typedef enum {
    OPSLET_SEC_REC_AUTH_INIT  = 0x01u,
    OPSLET_SEC_REC_AUTH_RESP  = 0x02u,
    OPSLET_SEC_REC_AUTH_RESET = 0x03u,
    OPSLET_SEC_REC_DATA_CTRL  = 0x04u,
    OPSLET_SEC_REC_DATA_FRAME = 0x05u,
    OPSLET_SEC_REC_STATUS     = 0x06u,
} opslet_sec_rec_type_t;

/* HTTP verification result codes */
typedef enum {
    OPSLET_SEC_HTTP_OK            =  0,
    OPSLET_SEC_HTTP_ERR_FORMAT    = -1, /* Missing/malformed headers -> unsigned 401 */
    OPSLET_SEC_HTTP_ERR_SIG       = -2, /* Invalid signature -> unsigned 401 */
    OPSLET_SEC_HTTP_ERR_SKEW      = -3, /* Valid sig, timestamp out of window -> signed 401 + X-Opslet-Server-Ts */
    OPSLET_SEC_HTTP_ERR_REPLAY    = -4, /* Replayed nonce -> signed 401 */
    OPSLET_SEC_HTTP_ERR_BODY_HASH = -5, /* Body SHA-256 mismatch -> signed 401 */
    OPSLET_SEC_HTTP_ERR_MODE      = -6, /* Encryption mode mismatch -> unsigned 401 */
} opslet_sec_http_rc_t;

/* Record unwrap result codes */
typedef enum {
    OPSLET_SEC_UNWRAP_OK           =  0,
    OPSLET_SEC_UNWRAP_ERR          = -1, /* Malformed, bad MAC/Tag, replay, or wrong record type */
    OPSLET_SEC_UNWRAP_UNKNOWN_SID  = -2, /* Well-formed data record with unknown sid (triggers AUTH_RESET) */
    OPSLET_SEC_UNWRAP_VER_MISMATCH = -3, /* Well-formed record with mismatched ver_alg (anti-downgrade) */
} opslet_sec_unwrap_rc_t;

/* =========================================================================
 * Low-level crypto primitives
 * ========================================================================= */

void opslet_sec_wipe(void *ptr, size_t len);
bool opslet_sec_ct_equal(const void *a, const void *b, size_t len);

/* Shared identifier validators for node_id / MQTT prefix / controller id */
bool opslet_sec_valid_node_id(const char *s, size_t len);
bool opslet_sec_valid_mqtt_prefix(const char *s, size_t len);
bool opslet_sec_valid_ctrl_id(const char *s, size_t len);
int  opslet_sec_format_mqtt_client_id(const char *mqtt_prefix, const char *node_id,
                                      char *out_buf, size_t out_cap);

void opslet_sec_hex_encode(const uint8_t *src, size_t src_len, char *out_hex);
bool opslet_sec_hex_decode(const char *hex, size_t hex_len, uint8_t *out, size_t out_len);
bool opslet_sec_valid_lower_hex(const char *s, size_t len, size_t expected_len);
bool opslet_sec_parse_u64_strict(const char *s, size_t len, uint64_t *out_val);
int  opslet_sec_gen_nonce_hex(char out_hex[33]);
uint64_t opslet_sec_clock_now_ms(int64_t clock_offset_ms);
int64_t  opslet_sec_clock_offset_ms(uint64_t server_ts_ms, uint64_t local_wall_ms);

void opslet_sec_sha256_bytes(const void *data, size_t len, uint8_t out[OPSLET_SEC_SHA256_SIZE]);
void opslet_sec_sha256_hex(const void *data, size_t len, char out_hex[65]);

typedef struct {
    mg_sha256_ctx inner;
    uint8_t       k_opad[64];
} opslet_hmac_sha256_t;

void opslet_hmac_sha256_init(opslet_hmac_sha256_t *ctx, const void *key, size_t key_len);
void opslet_hmac_sha256_update(opslet_hmac_sha256_t *ctx, const void *data, size_t len);
void opslet_hmac_sha256_final(opslet_hmac_sha256_t *ctx, uint8_t out[OPSLET_SEC_HMAC_SIZE]);
void opslet_sec_hmac_sha256(const void *key, size_t key_len,
                            const void *msg, size_t msg_len,
                            uint8_t out[OPSLET_SEC_HMAC_SIZE]);

void opslet_sec_hkdf_extract(const uint8_t *salt, size_t salt_len,
                             const uint8_t *ikm, size_t ikm_len,
                             uint8_t prk[OPSLET_SEC_HMAC_SIZE]);
int  opslet_sec_hkdf_expand(const uint8_t prk[OPSLET_SEC_HMAC_SIZE],
                            const uint8_t *info, size_t info_len,
                            uint8_t *okm, size_t okm_len);

/* RFC 8439 ChaCha20 streaming cipher & ChaCha20-Poly1305 AEAD */
typedef struct {
    uint32_t state[16];
    uint8_t  keystream[OPSLET_SEC_CHACHA20_BLOCK_SIZE];
    size_t   buf_pos;
    uint64_t total_bytes;
    uint64_t max_bytes;
    bool     failed;
} opslet_chacha20_ctx_t;

void opslet_chacha20_init(opslet_chacha20_ctx_t *ctx,
                          const uint8_t key[OPSLET_SEC_KEY_SIZE],
                          const uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE],
                          uint32_t initial_counter);
int  opslet_chacha20_update(opslet_chacha20_ctx_t *ctx,
                            const uint8_t *in, uint8_t *out, size_t len);
void opslet_chacha20_wipe(opslet_chacha20_ctx_t *ctx);

int  opslet_chacha20_poly1305_seal(const uint8_t key[OPSLET_SEC_KEY_SIZE],
                                   const uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE],
                                   const uint8_t *aad, size_t aad_len,
                                   const uint8_t *pt, size_t pt_len,
                                   uint8_t *out_ct,
                                   uint8_t out_tag[OPSLET_SEC_MAC_SIZE]);
bool opslet_chacha20_poly1305_open(const uint8_t key[OPSLET_SEC_KEY_SIZE],
                                   const uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE],
                                   const uint8_t *aad, size_t aad_len,
                                   const uint8_t *ct, size_t ct_len,
                                   const uint8_t tag[OPSLET_SEC_MAC_SIZE],
                                   uint8_t *out_pt);
int  opslet_chacha20_poly1305_seal_parts(const uint8_t key[OPSLET_SEC_KEY_SIZE],
                                         const uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE],
                                         const uint8_t *aad1, size_t aad1_len,
                                         const uint8_t *aad2, size_t aad2_len,
                                         const uint8_t *aad3, size_t aad3_len,
                                         const uint8_t *pt, size_t pt_len,
                                         uint8_t *out_ct,
                                         uint8_t out_tag[OPSLET_SEC_MAC_SIZE]);
bool opslet_chacha20_poly1305_open_parts(const uint8_t key[OPSLET_SEC_KEY_SIZE],
                                         const uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE],
                                         const uint8_t *aad1, size_t aad1_len,
                                         const uint8_t *aad2, size_t aad2_len,
                                         const uint8_t *aad3, size_t aad3_len,
                                         const uint8_t *ct, size_t ct_len,
                                         const uint8_t tag[OPSLET_SEC_MAC_SIZE],
                                         uint8_t *out_pt);

/* =========================================================================
 * HTTP bidirectional signing & replay cache
 * ========================================================================= */

typedef struct {
    uint64_t scope_hash;
    uint64_t expires_ms;
    uint64_t req_ts_ms;
    uint8_t  hash[OPSLET_SEC_SHA256_SIZE];
} opslet_sec_nonce_entry_t;

typedef struct {
    bool     active;
    uint64_t scope_hash;
    uint64_t min_req_ts_ms;
    uint64_t floor_expires_ms;
} opslet_sec_nonce_floor_t;

typedef struct {
    opslet_sec_nonce_entry_t entries[OPSLET_SEC_NONCE_CACHE_CAP];
    size_t                   count;
    opslet_sec_nonce_floor_t floors[OPSLET_SEC_NONCE_FLOOR_CAP];
} opslet_sec_nonce_cache_t;

void opslet_sec_nonce_cache_init(opslet_sec_nonce_cache_t *cache);
/* Returns true if nonce is fresh (and inserted), false if replayed or if
 * the cache cannot safely evict an entry without weakening replay protection. */
bool opslet_sec_nonce_cache_check_and_add_at(opslet_sec_nonce_cache_t *cache,
                                             const char *scope_key,
                                             const char *nonce_hex,
                                             uint64_t req_ts_ms,
                                             uint64_t now_wall_ms,
                                             uint64_t now_mono_ms);
/* Convenience wrapper using pal_wall_time_ms() as now_wall_ms */
bool opslet_sec_nonce_cache_check_and_add(opslet_sec_nonce_cache_t *cache,
                                          const char *scope_key,
                                          const char *nonce_hex,
                                          uint64_t req_ts_ms,
                                          uint64_t now_mono_ms);

/* Parses "OPSLET-HMAC-SHA256 <64-lower-hex>" (encrypt=false) or
 * "OPSLET-HMAC-SHA256-ENC <64-lower-hex>" (encrypt=true) strictly. */
bool opslet_sec_parse_auth_sig_ex(const char *hdr_val, size_t hdr_len,
                                  bool *out_encrypted, char out_sig_hex[65]);
bool opslet_sec_parse_auth_sig(const char *hdr_val, size_t hdr_len, char out_sig_hex[65]);

/* Derive per-request / per-response ChaCha20 key (32B) and nonce (12B) via HKDF-SHA256 */
int opslet_sec_http_derive_req_key(const char *sk, size_t sk_len,
                                   const char *node_id, size_t node_id_len,
                                   const char *req_nonce_hex,
                                   uint8_t out_key[OPSLET_SEC_KEY_SIZE],
                                   uint8_t out_nonce[OPSLET_SEC_AEAD_NONCE_SIZE]);
int opslet_sec_http_derive_resp_key(const char *sk, size_t sk_len,
                                    const char *node_id, size_t node_id_len,
                                    const char *req_nonce_hex,
                                    const char *resp_nonce_hex,
                                    uint8_t out_key[OPSLET_SEC_KEY_SIZE],
                                    uint8_t out_nonce[OPSLET_SEC_AEAD_NONCE_SIZE]);

int opslet_sec_http_sign_req_ex(const char *sk, size_t sk_len,
                                bool encrypt,
                                const char *method, size_t method_len,
                                const char *path, size_t path_len,
                                const char *raw_query, size_t raw_query_len,
                                const char *node_id, size_t node_id_len,
                                uint64_t req_ts,
                                const char *req_nonce_hex,
                                const char *content_sha256_hex,
                                char out_sig_hex[65]);

int opslet_sec_http_sign_req(const char *sk, size_t sk_len,
                             const char *method, size_t method_len,
                             const char *path, size_t path_len,
                             const char *raw_query, size_t raw_query_len,
                             const char *node_id, size_t node_id_len,
                             uint64_t req_ts,
                             const char *req_nonce_hex,
                             const char *content_sha256_hex,
                             char out_sig_hex[65]);

int opslet_sec_http_sign_resp_ex(const char *sk, size_t sk_len,
                                 bool encrypt,
                                 int http_status,
                                 const char *method, size_t method_len,
                                 const char *path, size_t path_len,
                                 const char *raw_query, size_t raw_query_len,
                                 const char *node_id, size_t node_id_len,
                                 const char *req_nonce_hex,
                                 uint64_t resp_ts,
                                 const char *resp_nonce_hex,
                                 const char *content_sha256_hex,
                                 char out_sig_hex[65]);

int opslet_sec_http_sign_resp(const char *sk, size_t sk_len,
                              int http_status,
                              const char *method, size_t method_len,
                              const char *path, size_t path_len,
                              const char *raw_query, size_t raw_query_len,
                              const char *node_id, size_t node_id_len,
                              const char *req_nonce_hex,
                              uint64_t resp_ts,
                              const char *resp_nonce_hex,
                              const char *content_sha256_hex,
                              char out_sig_hex[65]);

/* Verified HTTP request metadata needed to sign (and encrypt) the corresponding response */
typedef struct {
    char method[16];
    char path[256];
    char raw_query[4096];
    char node_id[128];
    char req_nonce[33];
    char req_content_sha256[65];
    uint64_t req_ts;
    bool encrypted;
} opslet_sec_http_req_ctx_t;

opslet_sec_http_rc_t opslet_sec_http_verify_req_ex(
    const char *sk, size_t sk_len,
    bool expected_encrypt,
    const char *method, size_t method_len,
    const char *path, size_t path_len,
    const char *raw_query, size_t raw_query_len,
    const char *node_id, size_t node_id_len,
    const char *hdr_auth, size_t hdr_auth_len,
    const char *hdr_ts, size_t hdr_ts_len,
    const char *hdr_nonce, size_t hdr_nonce_len,
    const char *hdr_content_sha256, size_t hdr_content_sha256_len,
    const char *actual_body_sha256_hex,
    uint64_t server_wall_ms,
    uint64_t server_mono_ms,
    opslet_sec_nonce_cache_t *nonce_cache,
    const char *scope_key,
    opslet_sec_http_req_ctx_t *out_ctx);

opslet_sec_http_rc_t opslet_sec_http_verify_req(
    const char *sk, size_t sk_len,
    const char *method, size_t method_len,
    const char *path, size_t path_len,
    const char *raw_query, size_t raw_query_len,
    const char *node_id, size_t node_id_len,
    const char *hdr_auth, size_t hdr_auth_len,
    const char *hdr_ts, size_t hdr_ts_len,
    const char *hdr_nonce, size_t hdr_nonce_len,
    const char *hdr_content_sha256, size_t hdr_content_sha256_len,
    const char *actual_body_sha256_hex,
    uint64_t server_wall_ms,
    uint64_t server_mono_ms,
    opslet_sec_nonce_cache_t *nonce_cache,
    const char *scope_key,
    opslet_sec_http_req_ctx_t *out_ctx);

int opslet_sec_http_format_resp_headers_ex(
    const char *sk, size_t sk_len,
    int http_status,
    const opslet_sec_http_req_ctx_t *req_ctx,
    const char *resp_content_sha256_hex,
    uint64_t resp_wall_ms,
    bool include_server_ts,
    const char *preset_resp_nonce_hex,
    char out_resp_nonce_hex[33],
    char *out_buf, size_t out_cap);

int opslet_sec_http_format_resp_headers(
    const char *sk, size_t sk_len,
    int http_status,
    const opslet_sec_http_req_ctx_t *req_ctx,
    const char *resp_content_sha256_hex,
    uint64_t resp_wall_ms,
    bool include_server_ts,
    char *out_buf, size_t out_cap);

int opslet_sec_http_format_req_headers_ex(
    const char *sk, size_t sk_len,
    bool encrypt,
    const char *method, size_t method_len,
    const char *path, size_t path_len,
    const char *raw_query, size_t raw_query_len,
    const char *node_id, size_t node_id_len,
    const char *content_sha256_hex,
    uint64_t req_ts,
    const char *preset_req_nonce_hex,
    char out_nonce_hex[33],
    char *out_buf, size_t out_cap);

int opslet_sec_http_format_req_headers(
    const char *sk, size_t sk_len,
    const char *method, size_t method_len,
    const char *path, size_t path_len,
    const char *raw_query, size_t raw_query_len,
    const char *node_id, size_t node_id_len,
    const char *content_sha256_hex,
    uint64_t req_ts,
    char out_nonce_hex[33],
    char *out_buf, size_t out_cap);

bool opslet_sec_http_verify_resp_ex(
    const char *sk, size_t sk_len,
    bool expected_encrypt,
    int http_status,
    const char *method, size_t method_len,
    const char *path, size_t path_len,
    const char *raw_query, size_t raw_query_len,
    const char *node_id, size_t node_id_len,
    const char *req_nonce_hex,
    const char *hdr_sig, size_t hdr_sig_len,
    const char *hdr_ts, size_t hdr_ts_len,
    const char *hdr_nonce, size_t hdr_nonce_len,
    const char *hdr_content_sha256, size_t hdr_content_sha256_len,
    const char *actual_body_sha256_hex,
    uint64_t *out_resp_ts,
    char out_expected_sha256[65],
    char out_resp_nonce_hex[33]);

bool opslet_sec_http_verify_resp(
    const char *sk, size_t sk_len,
    int http_status,
    const char *method, size_t method_len,
    const char *path, size_t path_len,
    const char *raw_query, size_t raw_query_len,
    const char *node_id, size_t node_id_len,
    const char *req_nonce_hex,
    const char *hdr_sig, size_t hdr_sig_len,
    const char *hdr_ts, size_t hdr_ts_len,
    const char *hdr_nonce, size_t hdr_nonce_len,
    const char *hdr_content_sha256, size_t hdr_content_sha256_len,
    const char *actual_body_sha256_hex,
    uint64_t *out_resp_ts,
    char out_expected_sha256[65]);

/* Split a request URI ("/path?query" or "/path") into path and raw query slices. */
void opslet_sec_http_split_uri(const char *uri,
                               const char **out_path, size_t *out_path_len,
                               const char **out_query, size_t *out_query_len);

bool opslet_sec_http_build_client_req_headers_ex(const char *sk,
                                                 const char *node_id,
                                                 bool encrypt,
                                                 int64_t clock_offset_ms,
                                                 const char *method,
                                                 const char *full_url,
                                                 const void *body, size_t body_len,
                                                 const char *content_sha256_hex,
                                                 const char *preset_req_nonce_hex,
                                                 char out_req_nonce[33],
                                                 char *out_hdrs, size_t out_hdrs_cap);

bool opslet_sec_http_build_client_req_headers(const char *sk,
                                              const char *node_id,
                                              int64_t clock_offset_ms,
                                              const char *method,
                                              const char *full_url,
                                              const void *body, size_t body_len,
                                              const char *content_sha256_hex,
                                              char out_req_nonce[33],
                                              char *out_hdrs, size_t out_hdrs_cap);

bool opslet_sec_http_verify_client_resp_ex(const char *sk,
                                           const char *node_id,
                                           bool expected_encrypt,
                                           struct mg_http_message *hm,
                                           const char *method,
                                           const char *req_uri,
                                           const char *req_nonce,
                                           bool check_body,
                                           char out_expected_sha[65],
                                           char out_resp_nonce[33],
                                           int64_t *io_clock_offset_ms,
                                           bool *out_calibrated);

bool opslet_sec_http_verify_client_resp(const char *sk,
                                        const char *node_id,
                                        struct mg_http_message *hm,
                                        const char *method,
                                        const char *req_uri,
                                        const char *req_nonce,
                                        bool check_body,
                                        char out_expected_sha[65],
                                        int64_t *io_clock_offset_ms,
                                        bool *out_calibrated);

/* =========================================================================
 * WS / MQTT outer security record layer, 2-step handshake & sliding window
 * ========================================================================= */

typedef struct {
    uint8_t  ver_alg;
    uint8_t  flags;
    uint64_t sid;
    uint64_t seq;
} opslet_sec_rec_hdr_t;

typedef struct {
    uint64_t max_seq;
    uint64_t bitmap;
} opslet_sec_replay_win_t;

typedef struct {
    bool                    active;
    uint64_t                sid;
    uint8_t                 k_c2a[OPSLET_SEC_KEY_SIZE];
    uint8_t                 k_a2c[OPSLET_SEC_KEY_SIZE];
    uint64_t                tx_seq;
    opslet_sec_replay_win_t rx_win;
} opslet_sec_keys_t;

typedef struct {
    bool              is_agent;
    bool              encrypt;
    opslet_sec_keys_t active;
    bool              has_active_nonce_init;
    uint8_t           active_nonce_init[OPSLET_SEC_NONCE_SIZE];
    opslet_sec_keys_t prev;
    uint64_t          prev_expires_ms;
    opslet_sec_keys_t pending[OPSLET_SEC_PENDING_CAP];
    uint64_t          pending_expires_ms[OPSLET_SEC_PENDING_CAP];
    uint8_t           pending_nonce_init[OPSLET_SEC_PENDING_CAP][OPSLET_SEC_NONCE_SIZE];
    uint8_t           seen_init_nonces[OPSLET_SEC_SEEN_INIT_CAP][OPSLET_SEC_NONCE_SIZE];
    uint8_t           seen_init_count;
    uint8_t           seen_init_next;
    bool              hs_in_flight;
    uint8_t           hs_nonce_init[OPSLET_SEC_NONCE_SIZE];
    uint64_t          hs_started_ms;
} opslet_sec_session_t;

bool opslet_sec_win_check(const opslet_sec_replay_win_t *w, uint64_t seq);
void opslet_sec_win_accept(opslet_sec_replay_win_t *w, uint64_t seq);

int opslet_sec_derive_keys_ex(const char *sk, size_t sk_len,
                              const uint8_t nonce_init[OPSLET_SEC_NONCE_SIZE],
                              const uint8_t nonce_resp[OPSLET_SEC_NONCE_SIZE],
                              const char *channel_id, size_t channel_id_len,
                              bool encrypt,
                              uint64_t *out_sid,
                              uint8_t out_k_c2a[OPSLET_SEC_KEY_SIZE],
                              uint8_t out_k_a2c[OPSLET_SEC_KEY_SIZE]);

int opslet_sec_derive_keys(const char *sk, size_t sk_len,
                           const uint8_t nonce_init[OPSLET_SEC_NONCE_SIZE],
                           const uint8_t nonce_resp[OPSLET_SEC_NONCE_SIZE],
                           const char *channel_id, size_t channel_id_len,
                           uint64_t *out_sid,
                           uint8_t out_k_c2a[OPSLET_SEC_KEY_SIZE],
                           uint8_t out_k_a2c[OPSLET_SEC_KEY_SIZE]);

/* Low-level record framing */
bool opslet_sec_rec_peek(const uint8_t *buf, size_t len,
                         opslet_sec_rec_hdr_t *out_hdr,
                         const uint8_t **out_payload, size_t *out_payload_len);

int  opslet_sec_rec_seal_ex(uint8_t ver_alg, uint8_t flags, uint64_t sid, uint64_t seq,
                            const void *key, size_t key_len,
                            const char *aad, size_t aad_len,
                            const uint8_t *payload, size_t payload_len,
                            uint8_t *out_buf, size_t out_cap, size_t *out_len);

int  opslet_sec_rec_seal(uint8_t flags, uint64_t sid, uint64_t seq,
                         const void *key, size_t key_len,
                         const char *aad, size_t aad_len,
                         const uint8_t *payload, size_t payload_len,
                         uint8_t *out_buf, size_t out_cap, size_t *out_len);

bool opslet_sec_rec_verify_mac(const uint8_t *buf, size_t len,
                               const void *key, size_t key_len,
                               const char *aad, size_t aad_len);

/* Session state machine */
void opslet_sec_session_init(opslet_sec_session_t *sess, bool is_agent);
void opslet_sec_session_init_ex(opslet_sec_session_t *sess, bool is_agent, bool encrypt);
void opslet_sec_session_set_encrypt(opslet_sec_session_t *sess, bool encrypt);
void opslet_sec_session_reset(opslet_sec_session_t *sess);
bool opslet_sec_session_is_ready(const opslet_sec_session_t *sess);
static inline uint8_t opslet_sec_session_expected_ver_alg(const opslet_sec_session_t *sess) {
    return (sess != NULL && sess->encrypt) ? OPSLET_SEC_VER_ALG_AEAD : OPSLET_SEC_VER_ALG;
}

/* Initiator step 1: generate AUTH_INIT packet */
int opslet_sec_session_build_init(opslet_sec_session_t *sess,
                                  const char *sk, size_t sk_len,
                                  const char *aad, size_t aad_len,
                                  const char *node_id, size_t node_id_len,
                                  uint64_t now_mono_ms,
                                  uint8_t *out_buf, size_t out_cap, size_t *out_len);

/* Responder step 2: verify AUTH_INIT and build AUTH_RESP packet.
 * If expected_node_id != NULL (non-empty), enforces exact match with payload node_id.
 * If activate_if_idle && !sess->active.active, activates immediately; otherwise installs into pending slot. */
int opslet_sec_session_handle_init(opslet_sec_session_t *sess,
                                   const char *sk, size_t sk_len,
                                   const char *rx_aad, size_t rx_aad_len,
                                   const char *tx_aad, size_t tx_aad_len,
                                   const char *channel_id, size_t channel_id_len,
                                   const char *expected_node_id,
                                   bool activate_if_idle,
                                   uint64_t now_mono_ms,
                                   const uint8_t *in_pkt, size_t in_len,
                                   char *out_node_id, size_t out_node_id_cap,
                                   uint8_t *out_resp, size_t out_resp_cap, size_t *out_resp_len);

/* Initiator step 2: verify AUTH_RESP and activate session (explicit monotonic clock) */
int opslet_sec_session_handle_resp_at(opslet_sec_session_t *sess,
                                      const char *sk, size_t sk_len,
                                      const char *rx_aad, size_t rx_aad_len,
                                      const char *channel_id, size_t channel_id_len,
                                      uint64_t now_mono_ms,
                                      const uint8_t *in_pkt, size_t in_len);

/* Initiator step 2: convenience wrapper using pal_time_ms() */
int opslet_sec_session_handle_resp(opslet_sec_session_t *sess,
                                   const char *sk, size_t sk_len,
                                   const char *rx_aad, size_t rx_aad_len,
                                   const char *channel_id, size_t channel_id_len,
                                   const uint8_t *in_pkt, size_t in_len);

/* Build a signed AUTH_RESET packet (flags=0x03, sid=unknown_sid, seq=0,
 * payload=16B random nonce). Output length is always OPSLET_SEC_RESET_PKT_SIZE. */
int opslet_sec_build_reset_ex(const char *sk, size_t sk_len,
                              const char *tx_aad, size_t tx_aad_len,
                              uint64_t unknown_sid,
                              bool encrypt,
                              uint8_t *out_buf, size_t out_cap, size_t *out_len);
int opslet_sec_build_reset(const char *sk, size_t sk_len,
                           const char *tx_aad, size_t tx_aad_len,
                           uint64_t unknown_sid,
                           uint8_t *out_buf, size_t out_cap, size_t *out_len);

/* AUTH_RESET verify (initiator receiving reset from responder) */
bool opslet_sec_session_verify_reset(const opslet_sec_session_t *sess,
                                     const char *sk, size_t sk_len,
                                     const char *rx_aad, size_t rx_aad_len,
                                     const uint8_t *in_pkt, size_t in_len);

/* Wrap DATA_CTRL (0x04) or DATA_FRAME (0x05). Sets *out_need_rekey when tx_seq >= 2^63. */
int opslet_sec_session_wrap_data(opslet_sec_session_t *sess,
                                 uint8_t rec_type,
                                 const char *tx_aad, size_t tx_aad_len,
                                 const uint8_t *payload, size_t payload_len,
                                 uint8_t *out_buf, size_t out_cap, size_t *out_len,
                                 bool *out_need_rekey);

/* Unwrap DATA_CTRL / DATA_FRAME. Handles ver_alg check, pending->active promotion,
 * replay window check, MAC/AEAD verify, and (when encrypt=true) decryption into out_pt_buf. */
opslet_sec_unwrap_rc_t opslet_sec_session_unwrap_data_ex(
    opslet_sec_session_t *sess,
    const char *rx_aad, size_t rx_aad_len,
    uint64_t now_mono_ms,
    const uint8_t *in_pkt, size_t in_len,
    uint8_t *out_rec_type,
    uint8_t *out_pt_buf, size_t out_pt_cap,
    const uint8_t **out_payload, size_t *out_payload_len,
    uint64_t *out_sid);

opslet_sec_unwrap_rc_t opslet_sec_session_unwrap_data(
    opslet_sec_session_t *sess,
    const char *rx_aad, size_t rx_aad_len,
    uint64_t now_mono_ms,
    const uint8_t *in_pkt, size_t in_len,
    uint8_t *out_rec_type,
    const uint8_t **out_payload, size_t *out_payload_len,
    uint64_t *out_sid);

/* MQTT encrypted status / LWT (ver_alg=0x12, flags=0x06, ChaCha20-Poly1305) */
int opslet_sec_mqtt_status_seal_with_salt(const char *sk, size_t sk_len,
                                          const char *status_topic, size_t status_topic_len,
                                          const uint8_t salt[OPSLET_SEC_NONCE_SIZE],
                                          const uint8_t *plaintext, size_t plaintext_len,
                                          uint8_t *out_buf, size_t out_cap, size_t *out_len);
int opslet_sec_mqtt_status_seal(const char *sk, size_t sk_len,
                                const char *status_topic, size_t status_topic_len,
                                const uint8_t *plaintext, size_t plaintext_len,
                                uint8_t *out_buf, size_t out_cap, size_t *out_len);
bool opslet_sec_mqtt_status_open(const char *sk, size_t sk_len,
                                 const char *status_topic, size_t status_topic_len,
                                 const uint8_t *in_pkt, size_t in_len,
                                 uint8_t *out_pt, size_t out_pt_cap, size_t *out_pt_len);

#ifdef __cplusplus
}
#endif

#endif /* OPSLET_SEC_H */
