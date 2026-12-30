/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

#include "opslet/sec.h"

#include "opslet/fmt.h"
#include "opslet/pal.h"
#include "opslet/protocol.h"

#include <ctype.h>
#include <limits.h>
#include <string.h>

/* =========================================================================
 * Internal helpers
 * ========================================================================= */

static inline void sec_put_u16be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t) ((v >> 8) & 0xFFu);
    p[1] = (uint8_t) (v & 0xFFu);
}

static inline void sec_put_u64be(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t) ((v >> 56) & 0xFFu);
    p[1] = (uint8_t) ((v >> 48) & 0xFFu);
    p[2] = (uint8_t) ((v >> 40) & 0xFFu);
    p[3] = (uint8_t) ((v >> 32) & 0xFFu);
    p[4] = (uint8_t) ((v >> 24) & 0xFFu);
    p[5] = (uint8_t) ((v >> 16) & 0xFFu);
    p[6] = (uint8_t) ((v >> 8) & 0xFFu);
    p[7] = (uint8_t) (v & 0xFFu);
}

static inline uint64_t sec_get_u64be(const uint8_t *p) {
    return ((uint64_t) p[0] << 56) |
           ((uint64_t) p[1] << 48) |
           ((uint64_t) p[2] << 40) |
           ((uint64_t) p[3] << 32) |
           ((uint64_t) p[4] << 24) |
           ((uint64_t) p[5] << 16) |
           ((uint64_t) p[6] << 8)  |
           (uint64_t) p[7];
}

/* Volatile write loop prevents the compiler from optimizing out key erasure. */
void opslet_sec_wipe(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *) ptr;
    size_t i;
    if (ptr == NULL) {
        return;
    }
    for (i = 0; i < len; i++) {
        p[i] = 0u;
    }
}

/* Constant-time byte comparison to avoid timing side-channels on MAC/sig checks. */
bool opslet_sec_ct_equal(const void *a, const void *b, size_t len) {
    const volatile uint8_t *pa = (const volatile uint8_t *) a;
    const volatile uint8_t *pb = (const volatile uint8_t *) b;
    uint8_t diff = 0u;
    size_t i;

    if (a == NULL || b == NULL) {
        return false;
    }
    for (i = 0; i < len; i++) {
        diff |= (uint8_t) (pa[i] ^ pb[i]);
    }
    return diff == 0u;
}

void opslet_sec_hex_encode(const uint8_t *src, size_t src_len, char *out_hex) {
    static const char lut[] = "0123456789abcdef";
    size_t i;
    if (out_hex == NULL) {
        return;
    }
    if (src == NULL) {
        out_hex[0] = '\0';
        return;
    }
    for (i = 0; i < src_len; i++) {
        out_hex[i * 2u] = lut[(src[i] >> 4) & 0x0Fu];
        out_hex[i * 2u + 1u] = lut[src[i] & 0x0Fu];
    }
    out_hex[src_len * 2u] = '\0';
}

bool opslet_sec_hex_decode(const char *hex, size_t hex_len, uint8_t *out, size_t out_len) {
    size_t i;
    if (hex == NULL || out == NULL || hex_len != out_len * 2u) {
        return false;
    }
    for (i = 0u; i < out_len; i++) {
        unsigned char hi = (unsigned char) hex[i * 2u];
        unsigned char lo = (unsigned char) hex[i * 2u + 1u];
        uint8_t v_hi;
        uint8_t v_lo;
        if (hi >= '0' && hi <= '9') {
            v_hi = (uint8_t) (hi - '0');
        } else if (hi >= 'a' && hi <= 'f') {
            v_hi = (uint8_t) (hi - 'a' + 10u);
        } else {
            return false;
        }
        if (lo >= '0' && lo <= '9') {
            v_lo = (uint8_t) (lo - '0');
        } else if (lo >= 'a' && lo <= 'f') {
            v_lo = (uint8_t) (lo - 'a' + 10u);
        } else {
            return false;
        }
        out[i] = (uint8_t) ((v_hi << 4) | v_lo);
    }
    return true;
}

bool opslet_sec_valid_lower_hex(const char *s, size_t len, size_t expected_len) {
    size_t i;
    if (s == NULL || len != expected_len) {
        return false;
    }
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char) s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

#if MG_ENABLE_CUSTOM_RANDOM
bool mg_random(void *buf, size_t len) {
    if (len == 0u) {
        return true;
    }
    if (buf == NULL) {
        return false;
    }
    return pal_random_bytes(buf, len) == 0;
}
#endif

bool opslet_sec_valid_node_id(const char *s, size_t len) {
    size_t i;
    if (s == NULL || len == 0u || len > OPSLET_SEC_MAX_NODE_ID_LEN) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        unsigned char ch = (unsigned char) s[i];
        bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                  (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' ||
                  ch == '.' || ch == ':';
        if (!ok) {
            return false;
        }
    }
    return true;
}

bool opslet_sec_valid_mqtt_prefix(const char *s, size_t len) {
    size_t i;
    if (s == NULL || len == 0u || len > OPSLET_SEC_MAX_MQTT_PREFIX_LEN) {
        return false;
    }
    if (s[0] == '/' || s[len - 1u] == '/') {
        return false;
    }
    for (i = 0u; i < len; i++) {
        unsigned char ch = (unsigned char) s[i];
        if (ch < 0x21u || ch > 0x7Eu || ch == '+' || ch == '#') {
            return false;
        }
        if (ch == '/' && i + 1u < len && s[i + 1u] == '/') {
            return false;
        }
    }
    return true;
}

bool opslet_sec_valid_ctrl_id(const char *s, size_t len) {
    size_t i;
    if (s == NULL || len == 0u || len > OPSLET_SEC_MAX_CTRL_ID_LEN) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        unsigned char ch = (unsigned char) s[i];
        bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                  (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.';
        if (!ok) {
            return false;
        }
    }
    return true;
}

static char sec_sanitize_mqtt_cid_char(char c) {
    unsigned char ch = (unsigned char) c;
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
        (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
        return c;
    }
    return '-';
}

int opslet_sec_format_mqtt_client_id(const char *mqtt_prefix, const char *node_id,
                                     char *out_buf, size_t out_cap) {
    const char *pfx = (mqtt_prefix != NULL && mqtt_prefix[0] != '\0') ? mqtt_prefix : "opslet";
    size_t plen;
    size_t nlen;
    size_t out_len;
    size_t pos;
    size_t i;

    if (node_id == NULL || out_buf == NULL) {
        return -1;
    }
    plen = strlen(pfx);
    nlen = strlen(node_id);
    if (!opslet_sec_valid_mqtt_prefix(pfx, plen) ||
        !opslet_sec_valid_node_id(node_id, nlen)) {
        return -1;
    }

    out_len = 8u + plen + nlen;
    if (out_len > OPSLET_SEC_MAX_MQTT_CLIENT_ID_LEN || out_cap < out_len + 1u) {
        return -1;
    }

    memcpy(out_buf, "opslet-", 7u);
    pos = 7u;
    for (i = 0u; i < plen; i++) {
        out_buf[pos++] = sec_sanitize_mqtt_cid_char(pfx[i]);
    }
    out_buf[pos++] = '-';
    for (i = 0u; i < nlen; i++) {
        out_buf[pos++] = sec_sanitize_mqtt_cid_char(node_id[i]);
    }
    out_buf[pos] = '\0';
    return (int) out_len;
}

bool opslet_sec_parse_u64_strict(const char *s, size_t len, uint64_t *out_val) {
    uint64_t acc = 0;
    size_t i;

    if (s == NULL || len == 0 || len > 20u || out_val == NULL) {
        return false;
    }
    if (len > 1u && s[0] == '0') {
        return false;
    }
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char) s[i];
        uint64_t d;
        if (c < '0' || c > '9') {
            return false;
        }
        d = (uint64_t) (c - '0');
        if (acc > (UINT64_MAX - d) / 10ULL) {
            return false;
        }
        acc = acc * 10ULL + d;
    }
    *out_val = acc;
    return true;
}

int opslet_sec_gen_nonce_hex(char out_hex[33]) {
    uint8_t raw[OPSLET_SEC_NONCE_SIZE];
    if (out_hex == NULL) {
        return -1;
    }
    if (pal_random_bytes(raw, sizeof(raw)) != 0) {
        return -1;
    }
    opslet_sec_hex_encode(raw, sizeof(raw), out_hex);
    opslet_sec_wipe(raw, sizeof(raw));
    return 0;
}

uint64_t opslet_sec_clock_now_ms(int64_t clock_offset_ms) {
    uint64_t now = pal_wall_time_ms();
    if (clock_offset_ms >= 0) {
        uint64_t off = (uint64_t) clock_offset_ms;
        return (now > UINT64_MAX - off) ? UINT64_MAX : (now + off);
    }
    {
        uint64_t neg = (uint64_t) (-(clock_offset_ms + 1)) + 1ULL;
        return (now > neg) ? (now - neg) : 0ULL;
    }
}

int64_t opslet_sec_clock_offset_ms(uint64_t server_ts_ms, uint64_t local_wall_ms) {
    if (server_ts_ms >= local_wall_ms) {
        uint64_t diff = server_ts_ms - local_wall_ms;
        if (diff > (uint64_t) INT64_MAX) {
            return INT64_MAX;
        }
        return (int64_t) diff;
    }
    {
        uint64_t diff = local_wall_ms - server_ts_ms;
        if (diff > (uint64_t) INT64_MAX) {
            return INT64_MIN;
        }
        return -(int64_t) diff;
    }
}

/* =========================================================================
 * SHA-256, HMAC-SHA256 & HKDF-SHA256
 * ========================================================================= */

void opslet_sec_sha256_bytes(const void *data, size_t len, uint8_t out[OPSLET_SEC_SHA256_SIZE]) {
    mg_sha256_ctx ctx;
    if (out == NULL) {
        return;
    }
    mg_sha256_init(&ctx);
    if (data != NULL && len > 0) {
        mg_sha256_update(&ctx, (const unsigned char *) data, len);
    }
    mg_sha256_final(out, &ctx);
    opslet_sec_wipe(&ctx, sizeof(ctx));
}

void opslet_sec_sha256_hex(const void *data, size_t len, char out_hex[65]) {
    uint8_t digest[OPSLET_SEC_SHA256_SIZE];
    if (out_hex == NULL) {
        return;
    }
    opslet_sec_sha256_bytes(data, len, digest);
    opslet_sec_hex_encode(digest, sizeof(digest), out_hex);
}

/* RFC 2104 HMAC-SHA256 initialization: keys >64B are hashed down first;
 * inner and outer pads are precomputed and key material is wiped from stack. */
void opslet_hmac_sha256_init(opslet_hmac_sha256_t *ctx, const void *key, size_t key_len) {
    uint8_t k_block[64];
    uint8_t k_ipad[64];
    size_t i;

    if (ctx == NULL) {
        return;
    }
    memset(k_block, 0, sizeof(k_block));
    if (key != NULL && key_len > 0) {
        if (key_len > sizeof(k_block)) {
            opslet_sec_sha256_bytes(key, key_len, k_block);
        } else {
            memcpy(k_block, key, key_len);
        }
    }
    for (i = 0; i < sizeof(k_block); i++) {
        k_ipad[i] = (uint8_t) (k_block[i] ^ 0x36u);
        ctx->k_opad[i] = (uint8_t) (k_block[i] ^ 0x5Cu);
    }
    mg_sha256_init(&ctx->inner);
    mg_sha256_update(&ctx->inner, k_ipad, sizeof(k_ipad));

    opslet_sec_wipe(k_block, sizeof(k_block));
    opslet_sec_wipe(k_ipad, sizeof(k_ipad));
}

void opslet_hmac_sha256_update(opslet_hmac_sha256_t *ctx, const void *data, size_t len) {
    if (ctx == NULL || data == NULL || len == 0) {
        return;
    }
    mg_sha256_update(&ctx->inner, (const unsigned char *) data, len);
}

void opslet_hmac_sha256_final(opslet_hmac_sha256_t *ctx, uint8_t out[OPSLET_SEC_HMAC_SIZE]) {
    uint8_t inner_hash[OPSLET_SEC_SHA256_SIZE];
    mg_sha256_ctx outer;

    if (ctx == NULL || out == NULL) {
        return;
    }
    mg_sha256_final(inner_hash, &ctx->inner);
    mg_sha256_init(&outer);
    mg_sha256_update(&outer, ctx->k_opad, sizeof(ctx->k_opad));
    mg_sha256_update(&outer, inner_hash, sizeof(inner_hash));
    mg_sha256_final(out, &outer);

    opslet_sec_wipe(inner_hash, sizeof(inner_hash));
    opslet_sec_wipe(ctx->k_opad, sizeof(ctx->k_opad));
    opslet_sec_wipe(&ctx->inner, sizeof(ctx->inner));
    opslet_sec_wipe(&outer, sizeof(outer));
}

void opslet_sec_hmac_sha256(const void *key, size_t key_len,
                            const void *msg, size_t msg_len,
                            uint8_t out[OPSLET_SEC_HMAC_SIZE]) {
    opslet_hmac_sha256_t ctx;
    opslet_hmac_sha256_init(&ctx, key, key_len);
    if (msg != NULL && msg_len > 0) {
        opslet_hmac_sha256_update(&ctx, msg, msg_len);
    }
    opslet_hmac_sha256_final(&ctx, out);
}

void opslet_sec_hkdf_extract(const uint8_t *salt, size_t salt_len,
                             const uint8_t *ikm, size_t ikm_len,
                             uint8_t prk[OPSLET_SEC_HMAC_SIZE]) {
    static const uint8_t zero_salt[OPSLET_SEC_SHA256_SIZE] = {0};
    if (salt == NULL || salt_len == 0) {
        opslet_sec_hmac_sha256(zero_salt, sizeof(zero_salt), ikm, ikm_len, prk);
    } else {
        opslet_sec_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
    }
}

int opslet_sec_hkdf_expand(const uint8_t prk[OPSLET_SEC_HMAC_SIZE],
                           const uint8_t *info, size_t info_len,
                           uint8_t *okm, size_t okm_len) {
    uint8_t t[OPSLET_SEC_HMAC_SIZE];
    size_t t_len = 0;
    size_t pos = 0;
    uint8_t counter = 1u;

    if (prk == NULL || (okm == NULL && okm_len > 0)) {
        return -1;
    }
    if (okm_len > 255u * OPSLET_SEC_HMAC_SIZE) {
        return -1;
    }
    while (pos < okm_len) {
        opslet_hmac_sha256_t ctx;
        size_t take;

        opslet_hmac_sha256_init(&ctx, prk, OPSLET_SEC_HMAC_SIZE);
        if (t_len > 0) {
            opslet_hmac_sha256_update(&ctx, t, t_len);
        }
        if (info != NULL && info_len > 0) {
            opslet_hmac_sha256_update(&ctx, info, info_len);
        }
        opslet_hmac_sha256_update(&ctx, &counter, 1u);
        opslet_hmac_sha256_final(&ctx, t);
        t_len = OPSLET_SEC_HMAC_SIZE;

        take = okm_len - pos;
        if (take > OPSLET_SEC_HMAC_SIZE) {
            take = OPSLET_SEC_HMAC_SIZE;
        }
        memcpy(okm + pos, t, take);
        pos += take;
        counter++;
    }
    opslet_sec_wipe(t, sizeof(t));
    return 0;
}

/* =========================================================================
 * HTTP Nonce Replay Cache
 * ========================================================================= */

void opslet_sec_nonce_cache_init(opslet_sec_nonce_cache_t *cache) {
    if (cache != NULL) {
        memset(cache, 0, sizeof(*cache));
    }
}

static void nonce_cache_hash(const char *scope_key, const char *nonce_hex,
                             uint8_t out_hash[OPSLET_SEC_SHA256_SIZE]) {
    mg_sha256_ctx ctx;
    const uint8_t sep = 0u;
    mg_sha256_init(&ctx);
    if (scope_key != NULL && scope_key[0] != '\0') {
        mg_sha256_update(&ctx, (const unsigned char *) scope_key, strlen(scope_key));
    }
    mg_sha256_update(&ctx, &sep, 1u);
    if (nonce_hex != NULL) {
        mg_sha256_update(&ctx, (const unsigned char *) nonce_hex, strlen(nonce_hex));
    }
    mg_sha256_final(out_hash, &ctx);
}

static uint64_t nonce_scope_hash(const char *scope_key) {
    uint8_t digest[OPSLET_SEC_SHA256_SIZE];
    size_t len = (scope_key != NULL) ? strlen(scope_key) : 0u;
    opslet_sec_sha256_bytes(scope_key, len, digest);
    return sec_get_u64be(digest);
}

static bool nonce_cache_floor_can_record(const opslet_sec_nonce_cache_t *cache,
                                         uint64_t scope_hash,
                                         bool has_free_floor) {
    size_t i;
    if (has_free_floor) {
        return true;
    }
    for (i = 0u; i < OPSLET_SEC_NONCE_FLOOR_CAP; i++) {
        if (cache->floors[i].active && cache->floors[i].scope_hash == scope_hash) {
            return true;
        }
    }
    return false;
}

static bool nonce_cache_update_floor(opslet_sec_nonce_cache_t *cache,
                                     uint64_t scope_hash,
                                     uint64_t new_floor,
                                     uint64_t floor_expires_ms,
                                     uint64_t now_mono_ms) {
    size_t i;
    size_t free_idx = OPSLET_SEC_NONCE_FLOOR_CAP;

    for (i = 0u; i < OPSLET_SEC_NONCE_FLOOR_CAP; i++) {
        opslet_sec_nonce_floor_t *fl = &cache->floors[i];
        if (fl->active && now_mono_ms >= fl->floor_expires_ms) {
            fl->active = false;
            fl->scope_hash = 0ULL;
            fl->min_req_ts_ms = 0ULL;
            fl->floor_expires_ms = 0ULL;
        }
        if (fl->active && fl->scope_hash == scope_hash) {
            if (new_floor > fl->min_req_ts_ms) {
                fl->min_req_ts_ms = new_floor;
            }
            if (floor_expires_ms > fl->floor_expires_ms) {
                fl->floor_expires_ms = floor_expires_ms;
            }
            return true;
        }
        if (!fl->active && free_idx == OPSLET_SEC_NONCE_FLOOR_CAP) {
            free_idx = i;
        }
    }

    if (free_idx == OPSLET_SEC_NONCE_FLOOR_CAP) {
        return false;
    }
    cache->floors[free_idx].active = true;
    cache->floors[free_idx].scope_hash = scope_hash;
    cache->floors[free_idx].min_req_ts_ms = new_floor;
    cache->floors[free_idx].floor_expires_ms = floor_expires_ms;
    return true;
}

/* Bounded anti-replay cache keyed by SHA-256(scope_key || 0x00 || nonce).
 * Maintains per-scope eviction floors (strictly victim_ts + 1) and only evicts
 * entries whose floor stays <= now_wall_ms (when non-zero) and can be recorded
 * without overwriting another scope's unexpired floor; otherwise fails closed. */
bool opslet_sec_nonce_cache_check_and_add_at(opslet_sec_nonce_cache_t *cache,
                                             const char *scope_key,
                                             const char *nonce_hex,
                                             uint64_t req_ts_ms,
                                             uint64_t now_wall_ms,
                                             uint64_t now_mono_ms) {
    uint8_t h[OPSLET_SEC_SHA256_SIZE];
    uint64_t scope_hash;
    size_t i;
    size_t write_idx;
    bool has_free_floor = false;

    if (cache == NULL || nonce_hex == NULL) {
        return false;
    }

    scope_hash = nonce_scope_hash(scope_key);

    for (i = 0u; i < OPSLET_SEC_NONCE_FLOOR_CAP; i++) {
        opslet_sec_nonce_floor_t *fl = &cache->floors[i];
        if (!fl->active) {
            has_free_floor = true;
            continue;
        }
        if (now_mono_ms >= fl->floor_expires_ms) {
            fl->active = false;
            fl->scope_hash = 0ULL;
            fl->min_req_ts_ms = 0ULL;
            fl->floor_expires_ms = 0ULL;
            has_free_floor = true;
            continue;
        }
        if (fl->scope_hash == scope_hash && req_ts_ms < fl->min_req_ts_ms) {
            return false;
        }
    }

    nonce_cache_hash(scope_key, nonce_hex, h);

    /* Compact expired entries while scanning for duplicates */
    write_idx = 0;
    for (i = 0; i < cache->count; i++) {
        if (cache->entries[i].expires_ms <= now_mono_ms) {
            continue;
        }
        if (write_idx != i) {
            cache->entries[write_idx] = cache->entries[i];
        }
        if (memcmp(cache->entries[write_idx].hash, h, sizeof(h)) == 0) {
            /* Finish compacting remaining live entries */
            size_t j;
            write_idx++;
            for (j = i + 1u; j < cache->count; j++) {
                if (cache->entries[j].expires_ms > now_mono_ms) {
                    if (write_idx != j) {
                        cache->entries[write_idx] = cache->entries[j];
                    }
                    write_idx++;
                }
            }
            cache->count = write_idx;
            return false;
        }
        write_idx++;
    }
    cache->count = write_idx;

    if (cache->count < OPSLET_SEC_NONCE_CACHE_CAP) {
        cache->entries[cache->count].scope_hash = scope_hash;
        cache->entries[cache->count].expires_ms = now_mono_ms + OPSLET_SEC_NONCE_TTL_MS;
        cache->entries[cache->count].req_ts_ms = req_ts_ms;
        memcpy(cache->entries[cache->count].hash, h, sizeof(h));
        cache->count++;
    } else {
        /* Only evict entries with req_ts_ms < UINT64_MAX and (now_wall_ms == 0 ||
         * req_ts_ms < now_wall_ms) whose scope floor can be stored without dropping
         * an unexpired floor. Prefer same-scope entries once a scope holds a fair
         * share (64 entries) or owns the oldest eligible entry; fail closed if no
         * safe victim exists. */
        size_t global_victim = 0u;
        bool has_global_victim = false;
        size_t same_victim = 0u;
        bool has_same_victim = false;
        size_t same_count = 0u;
        size_t victim;
        uint64_t victim_scope;
        uint64_t victim_ts;
        uint64_t victim_exp;
        uint64_t new_floor;

        for (i = 0u; i < cache->count; i++) {
            const opslet_sec_nonce_entry_t *e = &cache->entries[i];
            bool is_same = (e->scope_hash == scope_hash);
            bool eligible;

            if (is_same) {
                same_count++;
            }
            eligible = (e->req_ts_ms < UINT64_MAX) &&
                       (now_wall_ms == 0ULL || e->req_ts_ms < now_wall_ms) &&
                       nonce_cache_floor_can_record(cache, e->scope_hash, has_free_floor);
            if (!eligible) {
                continue;
            }
            if (!has_global_victim ||
                e->req_ts_ms < cache->entries[global_victim].req_ts_ms ||
                (e->req_ts_ms == cache->entries[global_victim].req_ts_ms &&
                 e->expires_ms < cache->entries[global_victim].expires_ms)) {
                global_victim = i;
                has_global_victim = true;
            }
            if (is_same) {
                if (!has_same_victim ||
                    e->req_ts_ms < cache->entries[same_victim].req_ts_ms ||
                    (e->req_ts_ms == cache->entries[same_victim].req_ts_ms &&
                     e->expires_ms < cache->entries[same_victim].expires_ms)) {
                    same_victim = i;
                    has_same_victim = true;
                }
            }
        }

        if (same_count >= 64u) {
            if (!has_same_victim) {
                return false;
            }
            victim = same_victim;
        } else if (has_same_victim &&
                   (!has_global_victim ||
                    cache->entries[same_victim].req_ts_ms <= cache->entries[global_victim].req_ts_ms)) {
            victim = same_victim;
        } else if (has_global_victim) {
            victim = global_victim;
        } else {
            return false;
        }

        victim_scope = cache->entries[victim].scope_hash;
        victim_ts = cache->entries[victim].req_ts_ms;
        victim_exp = cache->entries[victim].expires_ms;

        if (victim_scope == scope_hash && req_ts_ms <= victim_ts) {
            return false;
        }

        new_floor = victim_ts + 1ULL;
        if (!nonce_cache_update_floor(cache, victim_scope, new_floor, victim_exp, now_mono_ms)) {
            return false;
        }

        cache->entries[victim].scope_hash = scope_hash;
        cache->entries[victim].expires_ms = now_mono_ms + OPSLET_SEC_NONCE_TTL_MS;
        cache->entries[victim].req_ts_ms = req_ts_ms;
        memcpy(cache->entries[victim].hash, h, sizeof(h));
    }
    return true;
}

bool opslet_sec_nonce_cache_check_and_add(opslet_sec_nonce_cache_t *cache,
                                          const char *scope_key,
                                          const char *nonce_hex,
                                          uint64_t req_ts_ms,
                                          uint64_t now_mono_ms) {
    return opslet_sec_nonce_cache_check_and_add_at(cache, scope_key, nonce_hex,
                                                   req_ts_ms, pal_wall_time_ms(),
                                                   now_mono_ms);
}

/* =========================================================================
 * HTTP Bidirectional Signing & Verification
 * ========================================================================= */

bool opslet_sec_parse_auth_sig_ex(const char *hdr_val, size_t hdr_len,
                                  bool *out_encrypted, char out_sig_hex[65]) {
    const size_t plain_total = OPSLET_SEC_HTTP_SCHEME_LEN + 1u + 64u;
    const size_t enc_total = OPSLET_SEC_HTTP_SCHEME_ENC_LEN + 1u + 64u;
    size_t scheme_len;
    bool is_enc;

    if (hdr_val == NULL || out_sig_hex == NULL) {
        return false;
    }
    if (hdr_len == plain_total &&
        memcmp(hdr_val, OPSLET_SEC_HTTP_SCHEME, OPSLET_SEC_HTTP_SCHEME_LEN) == 0 &&
        hdr_val[OPSLET_SEC_HTTP_SCHEME_LEN] == ' ') {
        scheme_len = OPSLET_SEC_HTTP_SCHEME_LEN;
        is_enc = false;
    } else if (hdr_len == enc_total &&
               memcmp(hdr_val, OPSLET_SEC_HTTP_SCHEME_ENC, OPSLET_SEC_HTTP_SCHEME_ENC_LEN) == 0 &&
               hdr_val[OPSLET_SEC_HTTP_SCHEME_ENC_LEN] == ' ') {
        scheme_len = OPSLET_SEC_HTTP_SCHEME_ENC_LEN;
        is_enc = true;
    } else {
        return false;
    }
    if (!opslet_sec_valid_lower_hex(hdr_val + scheme_len + 1u, 64u, 64u)) {
        return false;
    }
    memcpy(out_sig_hex, hdr_val + scheme_len + 1u, 64u);
    out_sig_hex[64] = '\0';
    if (out_encrypted != NULL) {
        *out_encrypted = is_enc;
    }
    return true;
}

bool opslet_sec_parse_auth_sig(const char *hdr_val, size_t hdr_len, char out_sig_hex[65]) {
    bool is_enc = false;
    if (!opslet_sec_parse_auth_sig_ex(hdr_val, hdr_len, &is_enc, out_sig_hex)) {
        return false;
    }
    return !is_enc;
}

int opslet_sec_http_derive_req_key(const char *sk, size_t sk_len,
                                   const char *node_id, size_t node_id_len,
                                   const char *req_nonce_hex,
                                   uint8_t out_key[OPSLET_SEC_KEY_SIZE],
                                   uint8_t out_nonce[OPSLET_SEC_AEAD_NONCE_SIZE]) {
    uint8_t salt[OPSLET_SEC_NONCE_SIZE];
    uint8_t prk[OPSLET_SEC_HMAC_SIZE];
    uint8_t info[256];
    uint8_t okm[OPSLET_SEC_KEY_SIZE + OPSLET_SEC_AEAD_NONCE_SIZE];
    const char *prefix = "opslet-http-enc-req-v1|";
    const size_t prefix_len = 23u;

    if (sk == NULL || sk_len == 0u || req_nonce_hex == NULL ||
        out_key == NULL || out_nonce == NULL) {
        return -1;
    }
    if (node_id_len > 0u && (node_id == NULL || !opslet_sec_valid_node_id(node_id, node_id_len))) {
        return -1;
    }
    if (prefix_len + node_id_len > sizeof(info)) {
        return -1;
    }
    if (!opslet_sec_hex_decode(req_nonce_hex, strlen(req_nonce_hex), salt, sizeof(salt))) {
        return -1;
    }

    opslet_sec_hkdf_extract(salt, sizeof(salt), (const uint8_t *) sk, sk_len, prk);
    memcpy(info, prefix, prefix_len);
    if (node_id_len > 0u) {
        memcpy(info + prefix_len, node_id, node_id_len);
    }
    if (opslet_sec_hkdf_expand(prk, info, prefix_len + node_id_len, okm, sizeof(okm)) != 0) {
        opslet_sec_wipe(salt, sizeof(salt));
        opslet_sec_wipe(prk, sizeof(prk));
        return -1;
    }
    memcpy(out_key, okm, OPSLET_SEC_KEY_SIZE);
    memcpy(out_nonce, okm + OPSLET_SEC_KEY_SIZE, OPSLET_SEC_AEAD_NONCE_SIZE);

    opslet_sec_wipe(salt, sizeof(salt));
    opslet_sec_wipe(prk, sizeof(prk));
    opslet_sec_wipe(okm, sizeof(okm));
    return 0;
}

int opslet_sec_http_derive_resp_key(const char *sk, size_t sk_len,
                                    const char *node_id, size_t node_id_len,
                                    const char *req_nonce_hex,
                                    const char *resp_nonce_hex,
                                    uint8_t out_key[OPSLET_SEC_KEY_SIZE],
                                    uint8_t out_nonce[OPSLET_SEC_AEAD_NONCE_SIZE]) {
    uint8_t salt[OPSLET_SEC_NONCE_SIZE * 2u];
    uint8_t prk[OPSLET_SEC_HMAC_SIZE];
    uint8_t info[256];
    uint8_t okm[OPSLET_SEC_KEY_SIZE + OPSLET_SEC_AEAD_NONCE_SIZE];
    const char *prefix = "opslet-http-enc-resp-v1|";
    const size_t prefix_len = 24u;

    if (sk == NULL || sk_len == 0u || req_nonce_hex == NULL || resp_nonce_hex == NULL ||
        out_key == NULL || out_nonce == NULL) {
        return -1;
    }
    if (node_id_len > 0u && (node_id == NULL || !opslet_sec_valid_node_id(node_id, node_id_len))) {
        return -1;
    }
    if (prefix_len + node_id_len > sizeof(info)) {
        return -1;
    }
    if (!opslet_sec_hex_decode(req_nonce_hex, strlen(req_nonce_hex),
                               salt, OPSLET_SEC_NONCE_SIZE) ||
        !opslet_sec_hex_decode(resp_nonce_hex, strlen(resp_nonce_hex),
                               salt + OPSLET_SEC_NONCE_SIZE, OPSLET_SEC_NONCE_SIZE)) {
        opslet_sec_wipe(salt, sizeof(salt));
        return -1;
    }

    opslet_sec_hkdf_extract(salt, sizeof(salt), (const uint8_t *) sk, sk_len, prk);
    memcpy(info, prefix, prefix_len);
    if (node_id_len > 0u) {
        memcpy(info + prefix_len, node_id, node_id_len);
    }
    if (opslet_sec_hkdf_expand(prk, info, prefix_len + node_id_len, okm, sizeof(okm)) != 0) {
        opslet_sec_wipe(salt, sizeof(salt));
        opslet_sec_wipe(prk, sizeof(prk));
        return -1;
    }
    memcpy(out_key, okm, OPSLET_SEC_KEY_SIZE);
    memcpy(out_nonce, okm + OPSLET_SEC_KEY_SIZE, OPSLET_SEC_AEAD_NONCE_SIZE);

    opslet_sec_wipe(salt, sizeof(salt));
    opslet_sec_wipe(prk, sizeof(prk));
    opslet_sec_wipe(okm, sizeof(okm));
    return 0;
}

static void hmac_update_upper(opslet_hmac_sha256_t *ctx, const char *s, size_t len) {
    char tmp[32];
    size_t i = 0;
    while (i < len) {
        size_t n = len - i;
        size_t j;
        if (n > sizeof(tmp)) {
            n = sizeof(tmp);
        }
        for (j = 0; j < n; j++) {
            tmp[j] = (char) toupper((unsigned char) s[i + j]);
        }
        opslet_hmac_sha256_update(ctx, tmp, n);
        i += n;
    }
}

static void hmac_update_line(opslet_hmac_sha256_t *ctx, const char *s, size_t len) {
    static const char nl = '\n';
    if (s != NULL && len > 0) {
        opslet_hmac_sha256_update(ctx, s, len);
    }
    opslet_hmac_sha256_update(ctx, &nl, 1u);
}

static bool sec_canonical_field_valid(const char *s, size_t len) {
    size_t i;
    if (len == 0u) {
        return true;
    }
    if (s == NULL) {
        return false;
    }
    for (i = 0u; i < len; i++) {
        if (s[i] == '\n' || s[i] == '\r' || s[i] == '\0') {
            return false;
        }
    }
    return true;
}

/* Compute canonical HTTP request HMAC-SHA256 signature:
 *   "opslet-http-req[-enc]-v1\nMETHOD\npath\nraw_query\nnode_id\nts\nnonce\nbody_sha256" */
int opslet_sec_http_sign_req_ex(const char *sk, size_t sk_len,
                                bool encrypt,
                                const char *method, size_t method_len,
                                const char *path, size_t path_len,
                                const char *raw_query, size_t raw_query_len,
                                const char *node_id, size_t node_id_len,
                                uint64_t req_ts,
                                const char *req_nonce_hex,
                                const char *content_sha256_hex,
                                char out_sig_hex[65]) {
    opslet_hmac_sha256_t ctx;
    uint8_t mac[OPSLET_SEC_HMAC_SIZE];
    char ts_buf[32];
    int ts_len;
    static const char nl = '\n';
    const char *domain = encrypt ? "opslet-http-req-enc-v1" : "opslet-http-req-v1";
    const size_t domain_len = encrypt ? 22u : 18u;

    if (sk == NULL || sk_len == 0 || method == NULL || method_len == 0 ||
        path == NULL || path_len == 0 || req_nonce_hex == NULL ||
        content_sha256_hex == NULL || out_sig_hex == NULL) {
        return -1;
    }
    if (!sec_canonical_field_valid(method, method_len) ||
        !sec_canonical_field_valid(path, path_len) ||
        !sec_canonical_field_valid(raw_query, raw_query_len) ||
        !sec_canonical_field_valid(node_id, node_id_len) ||
        !opslet_sec_valid_lower_hex(req_nonce_hex, strlen(req_nonce_hex), 32u) ||
        !opslet_sec_valid_lower_hex(content_sha256_hex, strlen(content_sha256_hex), 64u)) {
        return -1;
    }

    ts_len = opslet_snprintf(ts_buf, sizeof(ts_buf), "%llu", (unsigned long long) req_ts);
    if (ts_len <= 0 || (size_t) ts_len >= sizeof(ts_buf)) {
        return -1;
    }

    opslet_hmac_sha256_init(&ctx, sk, sk_len);
    hmac_update_line(&ctx, domain, domain_len);
    hmac_update_upper(&ctx, method, method_len);
    opslet_hmac_sha256_update(&ctx, &nl, 1u);
    hmac_update_line(&ctx, path, path_len);
    hmac_update_line(&ctx, raw_query, raw_query_len);
    hmac_update_line(&ctx, node_id, node_id_len);
    hmac_update_line(&ctx, ts_buf, (size_t) ts_len);
    hmac_update_line(&ctx, req_nonce_hex, strlen(req_nonce_hex));
    opslet_hmac_sha256_update(&ctx, content_sha256_hex, strlen(content_sha256_hex));
    opslet_hmac_sha256_final(&ctx, mac);

    opslet_sec_hex_encode(mac, sizeof(mac), out_sig_hex);
    opslet_sec_wipe(mac, sizeof(mac));
    return 0;
}

int opslet_sec_http_sign_req(const char *sk, size_t sk_len,
                             const char *method, size_t method_len,
                             const char *path, size_t path_len,
                             const char *raw_query, size_t raw_query_len,
                             const char *node_id, size_t node_id_len,
                             uint64_t req_ts,
                             const char *req_nonce_hex,
                             const char *content_sha256_hex,
                             char out_sig_hex[65]) {
    return opslet_sec_http_sign_req_ex(sk, sk_len, false, method, method_len,
                                       path, path_len, raw_query, raw_query_len,
                                       node_id, node_id_len, req_ts, req_nonce_hex,
                                       content_sha256_hex, out_sig_hex);
}

/* Compute canonical HTTP response HMAC-SHA256 signature bound to the request nonce:
 *   "opslet-http-resp[-enc]-v1\nstatus\nMETHOD\npath\nraw_query\nnode_id\nreq_nonce\nresp_ts\nresp_nonce\nbody_sha256" */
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
                                 char out_sig_hex[65]) {
    opslet_hmac_sha256_t ctx;
    uint8_t mac[OPSLET_SEC_HMAC_SIZE];
    char status_buf[16];
    char ts_buf[32];
    int status_len;
    int ts_len;
    static const char nl = '\n';
    const char *domain = encrypt ? "opslet-http-resp-enc-v1" : "opslet-http-resp-v1";
    const size_t domain_len = encrypt ? 23u : 19u;

    if (sk == NULL || sk_len == 0 || http_status < 100 || http_status > 999 ||
        method == NULL || method_len == 0 || path == NULL || path_len == 0 ||
        req_nonce_hex == NULL || resp_nonce_hex == NULL ||
        content_sha256_hex == NULL || out_sig_hex == NULL) {
        return -1;
    }
    if (!sec_canonical_field_valid(method, method_len) ||
        !sec_canonical_field_valid(path, path_len) ||
        !sec_canonical_field_valid(raw_query, raw_query_len) ||
        !sec_canonical_field_valid(node_id, node_id_len) ||
        !opslet_sec_valid_lower_hex(req_nonce_hex, strlen(req_nonce_hex), 32u) ||
        !opslet_sec_valid_lower_hex(resp_nonce_hex, strlen(resp_nonce_hex), 32u) ||
        !opslet_sec_valid_lower_hex(content_sha256_hex, strlen(content_sha256_hex), 64u)) {
        return -1;
    }

    status_len = opslet_snprintf(status_buf, sizeof(status_buf), "%d", http_status);
    ts_len = opslet_snprintf(ts_buf, sizeof(ts_buf), "%llu", (unsigned long long) resp_ts);
    if (status_len <= 0 || (size_t) status_len >= sizeof(status_buf) ||
        ts_len <= 0 || (size_t) ts_len >= sizeof(ts_buf)) {
        return -1;
    }

    opslet_hmac_sha256_init(&ctx, sk, sk_len);
    hmac_update_line(&ctx, domain, domain_len);
    hmac_update_line(&ctx, status_buf, (size_t) status_len);
    hmac_update_upper(&ctx, method, method_len);
    opslet_hmac_sha256_update(&ctx, &nl, 1u);
    hmac_update_line(&ctx, path, path_len);
    hmac_update_line(&ctx, raw_query, raw_query_len);
    hmac_update_line(&ctx, node_id, node_id_len);
    hmac_update_line(&ctx, req_nonce_hex, strlen(req_nonce_hex));
    hmac_update_line(&ctx, ts_buf, (size_t) ts_len);
    hmac_update_line(&ctx, resp_nonce_hex, strlen(resp_nonce_hex));
    opslet_hmac_sha256_update(&ctx, content_sha256_hex, strlen(content_sha256_hex));
    opslet_hmac_sha256_final(&ctx, mac);

    opslet_sec_hex_encode(mac, sizeof(mac), out_sig_hex);
    opslet_sec_wipe(mac, sizeof(mac));
    return 0;
}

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
                              char out_sig_hex[65]) {
    return opslet_sec_http_sign_resp_ex(sk, sk_len, false, http_status,
                                        method, method_len, path, path_len,
                                        raw_query, raw_query_len, node_id, node_id_len,
                                        req_nonce_hex, resp_ts, resp_nonce_hex,
                                        content_sha256_hex, out_sig_hex);
}

static bool sec_copy_slice(char *dst, size_t dst_cap, const char *src, size_t src_len) {
    if (dst == NULL || dst_cap == 0 || src_len >= dst_cap) {
        return false;
    }
    if (src_len > 0) {
        if (src == NULL) {
            return false;
        }
        memcpy(dst, src, src_len);
    }
    dst[src_len] = '\0';
    return true;
}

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
    opslet_sec_http_req_ctx_t *out_ctx) {

    char provided_sig[65];
    char expected_sig[65];
    char nonce_buf[33];
    char sha_buf[65];
    uint64_t req_ts = 0;
    uint64_t diff_ms;
    bool req_encrypted = false;
    size_t i;

    if (out_ctx != NULL) {
        memset(out_ctx, 0, sizeof(*out_ctx));
    }
    if (sk == NULL || sk_len == 0 || method == NULL || method_len == 0 ||
        path == NULL || path_len == 0) {
        return OPSLET_SEC_HTTP_ERR_FORMAT;
    }

    /* Step 1: strict header format & encryption-mode validation */
    if (!opslet_sec_parse_auth_sig_ex(hdr_auth, hdr_auth_len, &req_encrypted, provided_sig)) {
        return OPSLET_SEC_HTTP_ERR_FORMAT;
    }
    if (req_encrypted != expected_encrypt) {
        return OPSLET_SEC_HTTP_ERR_MODE;
    }
    if (!opslet_sec_parse_u64_strict(hdr_ts, hdr_ts_len, &req_ts)) {
        return OPSLET_SEC_HTTP_ERR_FORMAT;
    }
    if (!opslet_sec_valid_lower_hex(hdr_nonce, hdr_nonce_len, 32u)) {
        return OPSLET_SEC_HTTP_ERR_FORMAT;
    }
    if (!opslet_sec_valid_lower_hex(hdr_content_sha256, hdr_content_sha256_len, 64u)) {
        return OPSLET_SEC_HTTP_ERR_FORMAT;
    }
    memcpy(nonce_buf, hdr_nonce, 32u);
    nonce_buf[32] = '\0';
    memcpy(sha_buf, hdr_content_sha256, 64u);
    sha_buf[64] = '\0';

    /* Step 2: verify HMAC-SHA256 signature BEFORE timestamp check */
    if (opslet_sec_http_sign_req_ex(sk, sk_len, expected_encrypt,
                                    method, method_len, path, path_len,
                                    raw_query, raw_query_len, node_id, node_id_len,
                                    req_ts, nonce_buf, sha_buf, expected_sig) != 0) {
        return OPSLET_SEC_HTTP_ERR_FORMAT;
    }
    if (!opslet_sec_ct_equal(provided_sig, expected_sig, 64u)) {
        opslet_sec_wipe(expected_sig, sizeof(expected_sig));
        return OPSLET_SEC_HTTP_ERR_SIG;
    }
    opslet_sec_wipe(expected_sig, sizeof(expected_sig));

    /* Signature verified: populate out_ctx so caller can sign any subsequent response (incl. 401 skew) */
    if (out_ctx != NULL) {
        if (method_len >= sizeof(out_ctx->method) ||
            path_len >= sizeof(out_ctx->path) ||
            raw_query_len >= sizeof(out_ctx->raw_query) ||
            node_id_len >= sizeof(out_ctx->node_id)) {
            return OPSLET_SEC_HTTP_ERR_FORMAT;
        }
        for (i = 0; i < method_len; i++) {
            out_ctx->method[i] = (char) toupper((unsigned char) method[i]);
        }
        out_ctx->method[method_len] = '\0';
        (void) sec_copy_slice(out_ctx->path, sizeof(out_ctx->path), path, path_len);
        (void) sec_copy_slice(out_ctx->raw_query, sizeof(out_ctx->raw_query), raw_query, raw_query_len);
        (void) sec_copy_slice(out_ctx->node_id, sizeof(out_ctx->node_id), node_id, node_id_len);
        memcpy(out_ctx->req_nonce, nonce_buf, sizeof(nonce_buf));
        memcpy(out_ctx->req_content_sha256, sha_buf, sizeof(sha_buf));
        out_ctx->req_ts = req_ts;
        out_ctx->encrypted = expected_encrypt;
    }

    /* Step 3: timestamp window (+/- 300s) */
    diff_ms = (server_wall_ms >= req_ts) ? (server_wall_ms - req_ts) : (req_ts - server_wall_ms);
    if (diff_ms > OPSLET_SEC_HTTP_WINDOW_MS) {
        return OPSLET_SEC_HTTP_ERR_SKEW;
    }

    /* Step 4: bounded nonce replay check */
    if (nonce_cache != NULL) {
        if (!opslet_sec_nonce_cache_check_and_add_at(nonce_cache, scope_key, nonce_buf,
                                                     req_ts, server_wall_ms, server_mono_ms)) {
            return OPSLET_SEC_HTTP_ERR_REPLAY;
        }
    }

    /* Step 5: optional immediate body SHA-256 verification */
    if (actual_body_sha256_hex != NULL) {
        if (!opslet_sec_valid_lower_hex(actual_body_sha256_hex, strlen(actual_body_sha256_hex), 64u) ||
            !opslet_sec_ct_equal(actual_body_sha256_hex, sha_buf, 64u)) {
            return OPSLET_SEC_HTTP_ERR_BODY_HASH;
        }
    }

    return OPSLET_SEC_HTTP_OK;
}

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
    opslet_sec_http_req_ctx_t *out_ctx) {
    return opslet_sec_http_verify_req_ex(
        sk, sk_len, false, method, method_len, path, path_len,
        raw_query, raw_query_len, node_id, node_id_len,
        hdr_auth, hdr_auth_len, hdr_ts, hdr_ts_len,
        hdr_nonce, hdr_nonce_len, hdr_content_sha256, hdr_content_sha256_len,
        actual_body_sha256_hex, server_wall_ms, server_mono_ms,
        nonce_cache, scope_key, out_ctx);
}

int opslet_sec_http_format_resp_headers_ex(
    const char *sk, size_t sk_len,
    int http_status,
    const opslet_sec_http_req_ctx_t *req_ctx,
    const char *resp_content_sha256_hex,
    uint64_t resp_wall_ms,
    bool include_server_ts,
    const char *preset_resp_nonce_hex,
    char out_resp_nonce_hex[33],
    char *out_buf, size_t out_cap) {

    char resp_nonce[33];
    char sig_hex[65];
    const char *sha = (resp_content_sha256_hex != NULL && resp_content_sha256_hex[0] != '\0')
                          ? resp_content_sha256_hex
                          : OPSLET_SEC_EMPTY_SHA256_HEX;
    const char *scheme;
    int n;

    if (out_resp_nonce_hex != NULL) {
        out_resp_nonce_hex[0] = '\0';
    }
    if (sk == NULL || sk_len == 0 || req_ctx == NULL || out_buf == NULL || out_cap == 0) {
        return -1;
    }
    if (!opslet_sec_valid_lower_hex(sha, strlen(sha), 64u)) {
        return -1;
    }
    if (preset_resp_nonce_hex != NULL && preset_resp_nonce_hex[0] != '\0') {
        if (!opslet_sec_valid_lower_hex(preset_resp_nonce_hex, strlen(preset_resp_nonce_hex), 32u)) {
            return -1;
        }
        memcpy(resp_nonce, preset_resp_nonce_hex, 33u);
    } else {
        if (opslet_sec_gen_nonce_hex(resp_nonce) != 0) {
            return -1;
        }
    }
    if (opslet_sec_http_sign_resp_ex(sk, sk_len, req_ctx->encrypted, http_status,
                                     req_ctx->method, strlen(req_ctx->method),
                                     req_ctx->path, strlen(req_ctx->path),
                                     req_ctx->raw_query, strlen(req_ctx->raw_query),
                                     req_ctx->node_id, strlen(req_ctx->node_id),
                                     req_ctx->req_nonce,
                                     resp_wall_ms, resp_nonce, sha,
                                     sig_hex) != 0) {
        return -1;
    }

    scheme = req_ctx->encrypted ? OPSLET_SEC_HTTP_SCHEME_ENC : OPSLET_SEC_HTTP_SCHEME;
    if (include_server_ts) {
        n = opslet_snprintf(out_buf, out_cap,
                            "X-Opslet-Ts: %llu\r\n"
                            "X-Opslet-Nonce: %s\r\n"
                            "X-Opslet-Content-Sha256: %s\r\n"
                            "X-Opslet-Sig: %s %s\r\n"
                            "X-Opslet-Server-Ts: %llu\r\n",
                            (unsigned long long) resp_wall_ms, resp_nonce, sha,
                            scheme, sig_hex,
                            (unsigned long long) resp_wall_ms);
    } else {
        n = opslet_snprintf(out_buf, out_cap,
                            "X-Opslet-Ts: %llu\r\n"
                            "X-Opslet-Nonce: %s\r\n"
                            "X-Opslet-Content-Sha256: %s\r\n"
                            "X-Opslet-Sig: %s %s\r\n",
                            (unsigned long long) resp_wall_ms, resp_nonce, sha,
                            scheme, sig_hex);
    }
    opslet_sec_wipe(sig_hex, sizeof(sig_hex));
    if (n < 0 || (size_t) n >= out_cap) {
        return -1;
    }
    if (out_resp_nonce_hex != NULL) {
        memcpy(out_resp_nonce_hex, resp_nonce, 33u);
    }
    return n;
}

int opslet_sec_http_format_resp_headers(
    const char *sk, size_t sk_len,
    int http_status,
    const opslet_sec_http_req_ctx_t *req_ctx,
    const char *resp_content_sha256_hex,
    uint64_t resp_wall_ms,
    bool include_server_ts,
    char *out_buf, size_t out_cap) {
    return opslet_sec_http_format_resp_headers_ex(
        sk, sk_len, http_status, req_ctx, resp_content_sha256_hex,
        resp_wall_ms, include_server_ts, NULL, NULL, out_buf, out_cap);
}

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
    char *out_buf, size_t out_cap) {

    char sig_hex[65];
    const char *sha = (content_sha256_hex != NULL && content_sha256_hex[0] != '\0')
                          ? content_sha256_hex
                          : OPSLET_SEC_EMPTY_SHA256_HEX;
    const char *scheme = encrypt ? OPSLET_SEC_HTTP_SCHEME_ENC : OPSLET_SEC_HTTP_SCHEME;
    int n;

    if (sk == NULL || sk_len == 0 || out_nonce_hex == NULL || out_buf == NULL || out_cap == 0) {
        return -1;
    }
    if (!opslet_sec_valid_lower_hex(sha, strlen(sha), 64u)) {
        return -1;
    }
    if (node_id_len > 0 && !opslet_sec_valid_node_id(node_id, node_id_len)) {
        return -1;
    }
    if (preset_req_nonce_hex != NULL && preset_req_nonce_hex[0] != '\0') {
        if (!opslet_sec_valid_lower_hex(preset_req_nonce_hex, strlen(preset_req_nonce_hex), 32u)) {
            return -1;
        }
        memcpy(out_nonce_hex, preset_req_nonce_hex, 33u);
    } else {
        if (opslet_sec_gen_nonce_hex(out_nonce_hex) != 0) {
            return -1;
        }
    }
    if (opslet_sec_http_sign_req_ex(sk, sk_len, encrypt, method, method_len, path, path_len,
                                    raw_query, raw_query_len, node_id, node_id_len,
                                    req_ts, out_nonce_hex, sha, sig_hex) != 0) {
        return -1;
    }
    if (node_id != NULL && node_id_len > 0) {
        n = opslet_snprintf(out_buf, out_cap,
                            "Authorization: %s %s\r\n"
                            "X-Opslet-Ts: %llu\r\n"
                            "X-Opslet-Nonce: %s\r\n"
                            "X-Opslet-Content-Sha256: %s\r\n"
                            "X-Node-Id: %.*s\r\n",
                            scheme, sig_hex,
                            (unsigned long long) req_ts, out_nonce_hex, sha,
                            (int) node_id_len, node_id);
    } else {
        n = opslet_snprintf(out_buf, out_cap,
                            "Authorization: %s %s\r\n"
                            "X-Opslet-Ts: %llu\r\n"
                            "X-Opslet-Nonce: %s\r\n"
                            "X-Opslet-Content-Sha256: %s\r\n",
                            scheme, sig_hex,
                            (unsigned long long) req_ts, out_nonce_hex, sha);
    }
    opslet_sec_wipe(sig_hex, sizeof(sig_hex));
    if (n < 0 || (size_t) n >= out_cap) {
        return -1;
    }
    return n;
}

int opslet_sec_http_format_req_headers(
    const char *sk, size_t sk_len,
    const char *method, size_t method_len,
    const char *path, size_t path_len,
    const char *raw_query, size_t raw_query_len,
    const char *node_id, size_t node_id_len,
    const char *content_sha256_hex,
    uint64_t req_ts,
    char out_nonce_hex[33],
    char *out_buf, size_t out_cap) {
    return opslet_sec_http_format_req_headers_ex(
        sk, sk_len, false, method, method_len, path, path_len,
        raw_query, raw_query_len, node_id, node_id_len,
        content_sha256_hex, req_ts, NULL, out_nonce_hex, out_buf, out_cap);
}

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
    char out_resp_nonce_hex[33]) {

    char provided_sig[65];
    char expected_sig[65];
    char resp_nonce[33];
    char sha_buf[65];
    uint64_t resp_ts = 0;
    bool resp_encrypted = false;

    if (out_resp_nonce_hex != NULL) {
        out_resp_nonce_hex[0] = '\0';
    }
    if (sk == NULL || sk_len == 0 || req_nonce_hex == NULL) {
        return false;
    }
    if (!opslet_sec_parse_auth_sig_ex(hdr_sig, hdr_sig_len, &resp_encrypted, provided_sig) ||
        resp_encrypted != expected_encrypt) {
        return false;
    }
    if (!opslet_sec_parse_u64_strict(hdr_ts, hdr_ts_len, &resp_ts)) {
        return false;
    }
    if (!opslet_sec_valid_lower_hex(hdr_nonce, hdr_nonce_len, 32u)) {
        return false;
    }
    if (!opslet_sec_valid_lower_hex(hdr_content_sha256, hdr_content_sha256_len, 64u)) {
        return false;
    }
    memcpy(resp_nonce, hdr_nonce, 32u);
    resp_nonce[32] = '\0';
    memcpy(sha_buf, hdr_content_sha256, 64u);
    sha_buf[64] = '\0';

    if (opslet_sec_http_sign_resp_ex(sk, sk_len, expected_encrypt, http_status,
                                     method, method_len, path, path_len,
                                     raw_query, raw_query_len, node_id, node_id_len,
                                     req_nonce_hex, resp_ts, resp_nonce, sha_buf,
                                     expected_sig) != 0) {
        return false;
    }
    if (!opslet_sec_ct_equal(provided_sig, expected_sig, 64u)) {
        opslet_sec_wipe(expected_sig, sizeof(expected_sig));
        return false;
    }
    opslet_sec_wipe(expected_sig, sizeof(expected_sig));

    if (actual_body_sha256_hex != NULL) {
        if (!opslet_sec_valid_lower_hex(actual_body_sha256_hex, strlen(actual_body_sha256_hex), 64u) ||
            !opslet_sec_ct_equal(actual_body_sha256_hex, sha_buf, 64u)) {
            return false;
        }
    }

    if (out_resp_ts != NULL) {
        *out_resp_ts = resp_ts;
    }
    if (out_expected_sha256 != NULL) {
        memcpy(out_expected_sha256, sha_buf, 65u);
    }
    if (out_resp_nonce_hex != NULL) {
        memcpy(out_resp_nonce_hex, resp_nonce, 33u);
    }
    return true;
}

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
    char out_expected_sha256[65]) {
    return opslet_sec_http_verify_resp_ex(
        sk, sk_len, false, http_status, method, method_len, path, path_len,
        raw_query, raw_query_len, node_id, node_id_len, req_nonce_hex,
        hdr_sig, hdr_sig_len, hdr_ts, hdr_ts_len, hdr_nonce, hdr_nonce_len,
        hdr_content_sha256, hdr_content_sha256_len, actual_body_sha256_hex,
        out_resp_ts, out_expected_sha256, NULL);
}

void opslet_sec_http_split_uri(const char *uri,
                               const char **out_path, size_t *out_path_len,
                               const char **out_query, size_t *out_query_len) {
    const char *q;
    if (uri == NULL) {
        if (out_path != NULL) *out_path = "";
        if (out_path_len != NULL) *out_path_len = 0u;
        if (out_query != NULL) *out_query = "";
        if (out_query_len != NULL) *out_query_len = 0u;
        return;
    }
    q = strchr(uri, '?');
    if (q != NULL) {
        if (out_path != NULL) *out_path = uri;
        if (out_path_len != NULL) *out_path_len = (size_t) (q - uri);
        if (out_query != NULL) *out_query = q + 1;
        if (out_query_len != NULL) *out_query_len = strlen(q + 1);
    } else {
        if (out_path != NULL) *out_path = uri;
        if (out_path_len != NULL) *out_path_len = strlen(uri);
        if (out_query != NULL) *out_query = "";
        if (out_query_len != NULL) *out_query_len = 0u;
    }
}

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
                                                 char *out_hdrs, size_t out_hdrs_cap) {
    const char *uri;
    const char *path = NULL;
    const char *query = NULL;
    size_t path_len = 0u;
    size_t query_len = 0u;
    const char *nid = (node_id != NULL) ? node_id : "";
    char sha_hex[65];
    const char *sha_ptr;
    char nonce_buf[33];
    uint64_t req_ts;

    if (out_req_nonce != NULL) {
        out_req_nonce[0] = '\0';
    }
    if (out_hdrs != NULL && out_hdrs_cap > 0u) {
        out_hdrs[0] = '\0';
    }
    if (sk == NULL || method == NULL || full_url == NULL ||
        out_hdrs == NULL || out_hdrs_cap == 0u) {
        return false;
    }

    if (content_sha256_hex != NULL && content_sha256_hex[0] != '\0') {
        sha_ptr = content_sha256_hex;
    } else if (body != NULL && body_len > 0u) {
        opslet_sec_sha256_hex(body, body_len, sha_hex);
        sha_ptr = sha_hex;
    } else {
        sha_ptr = OPSLET_SEC_EMPTY_SHA256_HEX;
    }

    uri = mg_url_uri(full_url);
    opslet_sec_http_split_uri(uri, &path, &path_len, &query, &query_len);
    req_ts = opslet_sec_clock_now_ms(clock_offset_ms);

    if (opslet_sec_http_format_req_headers_ex(
            sk, strlen(sk), encrypt,
            method, strlen(method),
            path, path_len, query, query_len,
            nid, strlen(nid),
            sha_ptr, req_ts, preset_req_nonce_hex, nonce_buf,
            out_hdrs, out_hdrs_cap) <= 0) {
        out_hdrs[0] = '\0';
        return false;
    }
    if (out_req_nonce != NULL) {
        memcpy(out_req_nonce, nonce_buf, 33u);
    }
    return true;
}

bool opslet_sec_http_build_client_req_headers(const char *sk,
                                              const char *node_id,
                                              int64_t clock_offset_ms,
                                              const char *method,
                                              const char *full_url,
                                              const void *body, size_t body_len,
                                              const char *content_sha256_hex,
                                              char out_req_nonce[33],
                                              char *out_hdrs, size_t out_hdrs_cap) {
    return opslet_sec_http_build_client_req_headers_ex(
        sk, node_id, false, clock_offset_ms, method, full_url,
        body, body_len, content_sha256_hex, NULL, out_req_nonce,
        out_hdrs, out_hdrs_cap);
}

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
                                           bool *out_calibrated) {
    const char *path = NULL;
    const char *query = NULL;
    size_t path_len = 0u;
    size_t query_len = 0u;
    const char *nid = (node_id != NULL) ? node_id : "";
    int status;
    struct mg_str *h_sig;
    struct mg_str *h_ts;
    struct mg_str *h_nonce;
    struct mg_str *h_sha;
    struct mg_str *h_srv_ts;
    char body_sha[65];
    const char *body_sha_ptr = NULL;
    uint64_t resp_ts = 0u;

    if (out_calibrated != NULL) {
        *out_calibrated = false;
    }
    if (out_expected_sha != NULL) {
        out_expected_sha[0] = '\0';
    }
    if (out_resp_nonce != NULL) {
        out_resp_nonce[0] = '\0';
    }
    if (sk == NULL || hm == NULL || method == NULL || req_uri == NULL ||
        req_nonce == NULL || req_nonce[0] == '\0') {
        return false;
    }

    status = mg_http_status(hm);
    opslet_sec_http_split_uri(req_uri, &path, &path_len, &query, &query_len);

    h_sig = mg_http_get_header(hm, "X-Opslet-Sig");
    h_ts = mg_http_get_header(hm, "X-Opslet-Ts");
    h_nonce = mg_http_get_header(hm, "X-Opslet-Nonce");
    h_sha = mg_http_get_header(hm, "X-Opslet-Content-Sha256");

    if (check_body) {
        if (hm->body.len == 0u) {
            body_sha_ptr = OPSLET_SEC_EMPTY_SHA256_HEX;
        } else {
            opslet_sec_sha256_hex(hm->body.buf, hm->body.len, body_sha);
            body_sha_ptr = body_sha;
        }
    }

    if (!opslet_sec_http_verify_resp_ex(
            sk, strlen(sk), expected_encrypt,
            status,
            method, strlen(method),
            path, path_len, query, query_len,
            nid, strlen(nid),
            req_nonce,
            h_sig != NULL ? h_sig->buf : NULL, h_sig != NULL ? h_sig->len : 0u,
            h_ts != NULL ? h_ts->buf : NULL, h_ts != NULL ? h_ts->len : 0u,
            h_nonce != NULL ? h_nonce->buf : NULL, h_nonce != NULL ? h_nonce->len : 0u,
            h_sha != NULL ? h_sha->buf : NULL, h_sha != NULL ? h_sha->len : 0u,
            body_sha_ptr,
            &resp_ts,
            out_expected_sha,
            out_resp_nonce)) {
        return false;
    }

    if (status == 401 && io_clock_offset_ms != NULL) {
        h_srv_ts = mg_http_get_header(hm, "X-Opslet-Server-Ts");
        if (h_srv_ts != NULL) {
            uint64_t srv_ts = 0u;
            if (opslet_sec_parse_u64_strict(h_srv_ts->buf, h_srv_ts->len, &srv_ts) &&
                srv_ts == resp_ts) {
                *io_clock_offset_ms = opslet_sec_clock_offset_ms(srv_ts, pal_wall_time_ms());
                if (out_calibrated != NULL) {
                    *out_calibrated = true;
                }
            }
        }
    }
    return true;
}

bool opslet_sec_http_verify_client_resp(const char *sk,
                                        const char *node_id,
                                        struct mg_http_message *hm,
                                        const char *method,
                                        const char *req_uri,
                                        const char *req_nonce,
                                        bool check_body,
                                        char out_expected_sha[65],
                                        int64_t *io_clock_offset_ms,
                                        bool *out_calibrated) {
    return opslet_sec_http_verify_client_resp_ex(
        sk, node_id, false, hm, method, req_uri, req_nonce, check_body,
        out_expected_sha, NULL, io_clock_offset_ms, out_calibrated);
}

/* =========================================================================
 * Sliding Window & Key Derivation
 * ========================================================================= */

/* 64-entry sliding replay window check/accept for binary session records.
 * Sequence numbers older than max_seq - 63 or already marked in bitmap are rejected. */
bool opslet_sec_win_check(const opslet_sec_replay_win_t *w, uint64_t seq) {
    uint64_t diff;
    if (w == NULL || seq == 0ULL) {
        return false;
    }
    if (w->max_seq == 0ULL || seq > w->max_seq) {
        return true;
    }
    diff = w->max_seq - seq;
    if (diff >= 64ULL) {
        return false;
    }
    return (w->bitmap & (1ULL << diff)) == 0ULL;
}

void opslet_sec_win_accept(opslet_sec_replay_win_t *w, uint64_t seq) {
    if (w == NULL || seq == 0ULL) {
        return;
    }
    if (w->max_seq == 0ULL) {
        w->max_seq = seq;
        w->bitmap = 1ULL;
    } else if (seq > w->max_seq) {
        uint64_t shift = seq - w->max_seq;
        if (shift >= 64ULL) {
            w->bitmap = 1ULL;
        } else {
            w->bitmap = (w->bitmap << shift) | 1ULL;
        }
        w->max_seq = seq;
    } else {
        uint64_t diff = w->max_seq - seq;
        if (diff < 64ULL) {
            w->bitmap |= (1ULL << diff);
        }
    }
}

/* Derive session ID (8B, clamped non-zero) and directional MAC keys
 * (32B client->agent, 32B agent->client) via HKDF-SHA256 bound to both
 * handshake nonces and channel_id. */
int opslet_sec_derive_keys_ex(const char *sk, size_t sk_len,
                              const uint8_t nonce_init[OPSLET_SEC_NONCE_SIZE],
                              const uint8_t nonce_resp[OPSLET_SEC_NONCE_SIZE],
                              const char *channel_id, size_t channel_id_len,
                              bool encrypt,
                              uint64_t *out_sid,
                              uint8_t out_k_c2a[OPSLET_SEC_KEY_SIZE],
                              uint8_t out_k_a2c[OPSLET_SEC_KEY_SIZE]) {
    uint8_t salt[OPSLET_SEC_NONCE_SIZE * 2u];
    uint8_t prk[OPSLET_SEC_HMAC_SIZE];
    uint8_t info[512];
    uint8_t okm[72];
    const char *prefix = encrypt ? "opslet-sec-v1-aead|" : "opslet-sec-v1|";
    const size_t prefix_len = encrypt ? 19u : 14u;
    uint64_t sid;

    if (sk == NULL || sk_len == 0 || nonce_init == NULL || nonce_resp == NULL ||
        channel_id == NULL || channel_id_len == 0 ||
        out_sid == NULL || out_k_c2a == NULL || out_k_a2c == NULL) {
        return -1;
    }
    if (channel_id_len > sizeof(info) - prefix_len) {
        return -1;
    }

    memcpy(salt, nonce_init, OPSLET_SEC_NONCE_SIZE);
    memcpy(salt + OPSLET_SEC_NONCE_SIZE, nonce_resp, OPSLET_SEC_NONCE_SIZE);
    opslet_sec_hkdf_extract(salt, sizeof(salt), (const uint8_t *) sk, sk_len, prk);

    memcpy(info, prefix, prefix_len);
    memcpy(info + prefix_len, channel_id, channel_id_len);
    if (opslet_sec_hkdf_expand(prk, info, prefix_len + channel_id_len, okm, sizeof(okm)) != 0) {
        opslet_sec_wipe(salt, sizeof(salt));
        opslet_sec_wipe(prk, sizeof(prk));
        return -1;
    }

    sid = sec_get_u64be(okm);
    if (sid == 0ULL) {
        sid = 1ULL;
    }
    *out_sid = sid;
    memcpy(out_k_c2a, okm + 8u, OPSLET_SEC_KEY_SIZE);
    memcpy(out_k_a2c, okm + 40u, OPSLET_SEC_KEY_SIZE);

    opslet_sec_wipe(salt, sizeof(salt));
    opslet_sec_wipe(prk, sizeof(prk));
    opslet_sec_wipe(okm, sizeof(okm));
    return 0;
}

int opslet_sec_derive_keys(const char *sk, size_t sk_len,
                           const uint8_t nonce_init[OPSLET_SEC_NONCE_SIZE],
                           const uint8_t nonce_resp[OPSLET_SEC_NONCE_SIZE],
                           const char *channel_id, size_t channel_id_len,
                           uint64_t *out_sid,
                           uint8_t out_k_c2a[OPSLET_SEC_KEY_SIZE],
                           uint8_t out_k_a2c[OPSLET_SEC_KEY_SIZE]) {
    return opslet_sec_derive_keys_ex(sk, sk_len, nonce_init, nonce_resp,
                                     channel_id, channel_id_len, false,
                                     out_sid, out_k_c2a, out_k_a2c);
}

/* =========================================================================
 * Security Record Framing
 * ========================================================================= */

bool opslet_sec_rec_peek(const uint8_t *buf, size_t len,
                         opslet_sec_rec_hdr_t *out_hdr,
                         const uint8_t **out_payload, size_t *out_payload_len) {
    uint8_t ver_alg;
    uint8_t flags;
    if (buf == NULL || len < OPSLET_SEC_OVERHEAD) {
        return false;
    }
    if (buf[0] != OPSLET_SEC_MAGIC0 || buf[1] != OPSLET_SEC_MAGIC1) {
        return false;
    }
    ver_alg = buf[2];
    if (ver_alg != OPSLET_SEC_VER_ALG && ver_alg != OPSLET_SEC_VER_ALG_AEAD) {
        return false;
    }
    flags = buf[3];
    if ((flags & 0xF8u) != 0u ||
        flags < (uint8_t) OPSLET_SEC_REC_AUTH_INIT ||
        flags > (uint8_t) OPSLET_SEC_REC_STATUS) {
        return false;
    }
    if (flags == (uint8_t) OPSLET_SEC_REC_STATUS && ver_alg != OPSLET_SEC_VER_ALG_AEAD) {
        return false;
    }
    if (out_hdr != NULL) {
        out_hdr->ver_alg = ver_alg;
        out_hdr->flags = flags;
        out_hdr->sid = sec_get_u64be(buf + 4u);
        out_hdr->seq = sec_get_u64be(buf + 12u);
    }
    if (out_payload != NULL) {
        *out_payload = buf + OPSLET_SEC_HDR_SIZE;
    }
    if (out_payload_len != NULL) {
        *out_payload_len = len - OPSLET_SEC_OVERHEAD;
    }
    return true;
}

/* Compute truncated 16B HMAC-SHA256 over (be16(aad_len) || aad || header || payload)
 * so records cannot be transplanted across channels or directions. */
static bool sec_compute_rec_mac(const void *key, size_t key_len,
                                const char *aad, size_t aad_len,
                                const uint8_t *hdr_and_payload, size_t hdr_and_payload_len,
                                uint8_t out_mac[OPSLET_SEC_MAC_SIZE]) {
    opslet_hmac_sha256_t ctx;
    uint8_t aad_len_be[2];
    uint8_t full_mac[OPSLET_SEC_HMAC_SIZE];

    if (key == NULL || key_len == 0 || aad_len > 0xFFFFu ||
        hdr_and_payload == NULL || hdr_and_payload_len < OPSLET_SEC_HDR_SIZE) {
        return false;
    }

    sec_put_u16be(aad_len_be, (uint16_t) aad_len);
    opslet_hmac_sha256_init(&ctx, key, key_len);
    opslet_hmac_sha256_update(&ctx, aad_len_be, 2u);
    if (aad != NULL && aad_len > 0) {
        opslet_hmac_sha256_update(&ctx, aad, aad_len);
    }
    opslet_hmac_sha256_update(&ctx, hdr_and_payload, hdr_and_payload_len);
    opslet_hmac_sha256_final(&ctx, full_mac);
    memcpy(out_mac, full_mac, OPSLET_SEC_MAC_SIZE);
    opslet_sec_wipe(full_mac, sizeof(full_mac));
    return true;
}

int opslet_sec_rec_seal_ex(uint8_t ver_alg, uint8_t flags, uint64_t sid, uint64_t seq,
                           const void *key, size_t key_len,
                           const char *aad, size_t aad_len,
                           const uint8_t *payload, size_t payload_len,
                           uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    size_t total;
    uint8_t mac[OPSLET_SEC_MAC_SIZE];

    if (out_len != NULL) {
        *out_len = 0;
    }
    if (out_buf == NULL || key == NULL || key_len == 0 || aad_len > 0xFFFFu) {
        return -1;
    }
    if (ver_alg != OPSLET_SEC_VER_ALG && ver_alg != OPSLET_SEC_VER_ALG_AEAD) {
        return -1;
    }
    if ((flags & 0xF8u) != 0u ||
        flags < (uint8_t) OPSLET_SEC_REC_AUTH_INIT ||
        flags > (uint8_t) OPSLET_SEC_REC_DATA_FRAME) {
        return -1;
    }
    if (ver_alg == OPSLET_SEC_VER_ALG_AEAD &&
        (flags == (uint8_t) OPSLET_SEC_REC_DATA_CTRL ||
         flags == (uint8_t) OPSLET_SEC_REC_DATA_FRAME)) {
        return -1;
    }
    if (payload_len > 0 && payload == NULL) {
        return -1;
    }
    if (payload_len > SIZE_MAX - OPSLET_SEC_OVERHEAD) {
        return -1;
    }
    total = OPSLET_SEC_OVERHEAD + payload_len;
    if (out_cap < total) {
        return -1;
    }

    out_buf[0] = OPSLET_SEC_MAGIC0;
    out_buf[1] = OPSLET_SEC_MAGIC1;
    out_buf[2] = ver_alg;
    out_buf[3] = flags;
    sec_put_u64be(out_buf + 4u, sid);
    sec_put_u64be(out_buf + 12u, seq);
    if (payload_len > 0) {
        memcpy(out_buf + OPSLET_SEC_HDR_SIZE, payload, payload_len);
    }
    if (!sec_compute_rec_mac(key, key_len, aad, aad_len,
                             out_buf, OPSLET_SEC_HDR_SIZE + payload_len, mac)) {
        return -1;
    }
    memcpy(out_buf + OPSLET_SEC_HDR_SIZE + payload_len, mac, OPSLET_SEC_MAC_SIZE);
    opslet_sec_wipe(mac, sizeof(mac));
    if (out_len != NULL) {
        *out_len = total;
    }
    return 0;
}

int opslet_sec_rec_seal(uint8_t flags, uint64_t sid, uint64_t seq,
                        const void *key, size_t key_len,
                        const char *aad, size_t aad_len,
                        const uint8_t *payload, size_t payload_len,
                        uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    return opslet_sec_rec_seal_ex(OPSLET_SEC_VER_ALG, flags, sid, seq,
                                  key, key_len, aad, aad_len,
                                  payload, payload_len, out_buf, out_cap, out_len);
}

bool opslet_sec_rec_verify_mac(const uint8_t *buf, size_t len,
                               const void *key, size_t key_len,
                               const char *aad, size_t aad_len) {
    uint8_t expected[OPSLET_SEC_MAC_SIZE];
    bool ok;

    if (buf == NULL || len < OPSLET_SEC_OVERHEAD) {
        return false;
    }
    if (!sec_compute_rec_mac(key, key_len, aad, aad_len,
                             buf, len - OPSLET_SEC_MAC_SIZE, expected)) {
        return false;
    }
    ok = opslet_sec_ct_equal(expected, buf + (len - OPSLET_SEC_MAC_SIZE), OPSLET_SEC_MAC_SIZE);
    opslet_sec_wipe(expected, sizeof(expected));
    return ok;
}

/* =========================================================================
 * Session State Machine (2-Step Binary Handshake + Pending Slot)
 * ========================================================================= */

void opslet_sec_session_init_ex(opslet_sec_session_t *sess, bool is_agent, bool encrypt) {
    if (sess == NULL) {
        return;
    }
    memset(sess, 0, sizeof(*sess));
    sess->is_agent = is_agent;
    sess->encrypt = encrypt;
}

void opslet_sec_session_init(opslet_sec_session_t *sess, bool is_agent) {
    opslet_sec_session_init_ex(sess, is_agent, false);
}

void opslet_sec_session_set_encrypt(opslet_sec_session_t *sess, bool encrypt) {
    if (sess == NULL || sess->encrypt == encrypt) {
        return;
    }
    sess->encrypt = encrypt;
    opslet_sec_session_reset(sess);
}

void opslet_sec_session_reset(opslet_sec_session_t *sess) {
    bool is_agent;
    bool encrypt;
    if (sess == NULL) {
        return;
    }
    is_agent = sess->is_agent;
    encrypt = sess->encrypt;
    opslet_sec_wipe(sess, sizeof(*sess));
    sess->is_agent = is_agent;
    sess->encrypt = encrypt;
}

bool opslet_sec_session_is_ready(const opslet_sec_session_t *sess) {
    return sess != NULL && sess->active.active;
}

int opslet_sec_session_build_init(opslet_sec_session_t *sess,
                                  const char *sk, size_t sk_len,
                                  const char *aad, size_t aad_len,
                                  const char *node_id, size_t node_id_len,
                                  uint64_t now_mono_ms,
                                  uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    uint8_t nonce_init[OPSLET_SEC_NONCE_SIZE];
    uint8_t payload[OPSLET_SEC_NONCE_SIZE + 1u + OPSLET_SEC_MAX_NODE_ID_LEN];

    if (sess == NULL || sk == NULL || sk_len == 0 || node_id_len > OPSLET_SEC_MAX_NODE_ID_LEN) {
        return -1;
    }
    if (node_id_len > 0 && !opslet_sec_valid_node_id(node_id, node_id_len)) {
        return -1;
    }
    if (pal_random_bytes(nonce_init, sizeof(nonce_init)) != 0) {
        return -1;
    }
    memcpy(payload, nonce_init, OPSLET_SEC_NONCE_SIZE);
    payload[OPSLET_SEC_NONCE_SIZE] = (uint8_t) node_id_len;
    if (node_id_len > 0) {
        memcpy(payload + OPSLET_SEC_NONCE_SIZE + 1u, node_id, node_id_len);
    }

    if (opslet_sec_rec_seal_ex(opslet_sec_session_expected_ver_alg(sess),
                               (uint8_t) OPSLET_SEC_REC_AUTH_INIT, 0ULL, 0ULL,
                               sk, sk_len, aad, aad_len,
                               payload, OPSLET_SEC_NONCE_SIZE + 1u + node_id_len,
                               out_buf, out_cap, out_len) != 0) {
        opslet_sec_wipe(nonce_init, sizeof(nonce_init));
        opslet_sec_wipe(payload, sizeof(payload));
        return -1;
    }
    memcpy(sess->hs_nonce_init, nonce_init, OPSLET_SEC_NONCE_SIZE);
    opslet_sec_wipe(nonce_init, sizeof(nonce_init));
    opslet_sec_wipe(payload, sizeof(payload));
    sess->hs_in_flight = true;
    sess->hs_started_ms = now_mono_ms;
    return 0;
}

#define OPSLET_SEC_PENDING_MIN_HOLD_MS 1000ULL

static bool sec_session_seen_init_has(const opslet_sec_session_t *sess,
                                      const uint8_t nonce[OPSLET_SEC_NONCE_SIZE]) {
    size_t i;
    size_t n = sess->seen_init_count;
    if (n > OPSLET_SEC_SEEN_INIT_CAP) {
        n = OPSLET_SEC_SEEN_INIT_CAP;
    }
    for (i = 0u; i < n; i++) {
        if (opslet_sec_ct_equal(sess->seen_init_nonces[i], nonce, OPSLET_SEC_NONCE_SIZE)) {
            return true;
        }
    }
    return false;
}

static void sec_session_seen_init_record(opslet_sec_session_t *sess,
                                         const uint8_t nonce[OPSLET_SEC_NONCE_SIZE]) {
    size_t idx = sess->seen_init_next % OPSLET_SEC_SEEN_INIT_CAP;
    memcpy(sess->seen_init_nonces[idx], nonce, OPSLET_SEC_NONCE_SIZE);
    sess->seen_init_next = (uint8_t) ((idx + 1u) % OPSLET_SEC_SEEN_INIT_CAP);
    if (sess->seen_init_count < OPSLET_SEC_SEEN_INIT_CAP) {
        sess->seen_init_count++;
    }
}

/* Handle AUTH_INIT on responder: verify SK MAC, reject nonce replays against
 * active, live pending slots, and bounded recent nonce_init history, derive
 * new keys, and return AUTH_RESP. New keys are staged in pending[] until the
 * initiator proves possession by sending a valid data record (unless
 * activate_if_idle is true and idle). */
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
                                   uint8_t *out_resp, size_t out_resp_cap, size_t *out_resp_len) {
    opslet_sec_rec_hdr_t hdr;
    const uint8_t *payload = NULL;
    size_t payload_len = 0;
    uint8_t nid_len;
    const char *nid_ptr;
    uint8_t nonce_resp[OPSLET_SEC_NONCE_SIZE];
    uint8_t resp_payload[OPSLET_SEC_NONCE_SIZE * 2u];
    opslet_sec_keys_t next_keys;
    size_t target_slot = OPSLET_SEC_PENDING_CAP;

    if (sess == NULL || sk == NULL || sk_len == 0 || in_pkt == NULL || out_resp == NULL) {
        return -1;
    }
    if (!opslet_sec_rec_peek(in_pkt, in_len, &hdr, &payload, &payload_len)) {
        return -1;
    }
    if (hdr.ver_alg != opslet_sec_session_expected_ver_alg(sess)) {
        return -1;
    }
    if (hdr.flags != (uint8_t) OPSLET_SEC_REC_AUTH_INIT || hdr.sid != 0ULL || hdr.seq != 0ULL) {
        return -1;
    }
    if (payload_len < OPSLET_SEC_NONCE_SIZE + 1u) {
        return -1;
    }
    nid_len = payload[OPSLET_SEC_NONCE_SIZE];
    if (nid_len > OPSLET_SEC_MAX_NODE_ID_LEN ||
        payload_len != (size_t) OPSLET_SEC_NONCE_SIZE + 1u + (size_t) nid_len) {
        return -1;
    }
    nid_ptr = (const char *) (payload + OPSLET_SEC_NONCE_SIZE + 1u);
    if (nid_len > 0 && !opslet_sec_valid_node_id(nid_ptr, (size_t) nid_len)) {
        return -1;
    }
    if (expected_node_id != NULL && expected_node_id[0] != '\0') {
        size_t exp_len = strlen(expected_node_id);
        if (exp_len != (size_t) nid_len || memcmp(nid_ptr, expected_node_id, exp_len) != 0) {
            return -1;
        }
    }

    /* Verify MAC with SK */
    if (!opslet_sec_rec_verify_mac(in_pkt, in_len, sk, sk_len, rx_aad, rx_aad_len)) {
        return -1;
    }

    /* Reject replayed AUTH_INIT against active, live pending, and recent seen history */
    {
        size_t i;
        if (sess->active.active && sess->has_active_nonce_init &&
            opslet_sec_ct_equal(sess->active_nonce_init, payload, OPSLET_SEC_NONCE_SIZE)) {
            return -1;
        }
        if (sec_session_seen_init_has(sess, payload)) {
            return -1;
        }
        for (i = 0u; i < OPSLET_SEC_PENDING_CAP; i++) {
            if (sess->pending[i].active && sess->pending_expires_ms[i] <= now_mono_ms) {
                opslet_sec_wipe(&sess->pending[i], sizeof(sess->pending[i]));
                opslet_sec_wipe(sess->pending_nonce_init[i], sizeof(sess->pending_nonce_init[i]));
                sess->pending_expires_ms[i] = 0ULL;
            } else if (sess->pending[i].active &&
                       opslet_sec_ct_equal(sess->pending_nonce_init[i], payload, OPSLET_SEC_NONCE_SIZE)) {
                return -1;
            }
        }
    }

    /* If staging into pending[], pick a slot up front and protect fresh slots from flood eviction */
    if (!(activate_if_idle && !sess->active.active)) {
        size_t i;
        for (i = 0u; i < OPSLET_SEC_PENDING_CAP; i++) {
            if (!sess->pending[i].active) {
                target_slot = i;
                break;
            }
        }
        if (target_slot == OPSLET_SEC_PENDING_CAP) {
            size_t oldest = 0u;
            for (i = 1u; i < OPSLET_SEC_PENDING_CAP; i++) {
                if (sess->pending_expires_ms[i] < sess->pending_expires_ms[oldest]) {
                    oldest = i;
                }
            }
            if (sess->pending_expires_ms[oldest] >
                now_mono_ms + (OPSLET_SEC_PENDING_TTL_MS - OPSLET_SEC_PENDING_MIN_HOLD_MS)) {
                return -1;
            }
            target_slot = oldest;
        }
    }

    if (pal_random_bytes(nonce_resp, sizeof(nonce_resp)) != 0) {
        return -1;
    }

    memset(&next_keys, 0, sizeof(next_keys));
    if (opslet_sec_derive_keys_ex(sk, sk_len, payload, nonce_resp,
                                  channel_id, channel_id_len, sess->encrypt,
                                  &next_keys.sid, next_keys.k_c2a, next_keys.k_a2c) != 0) {
        opslet_sec_wipe(nonce_resp, sizeof(nonce_resp));
        return -1;
    }
    next_keys.active = true;
    next_keys.tx_seq = 0ULL;

    memcpy(resp_payload, payload, OPSLET_SEC_NONCE_SIZE);
    memcpy(resp_payload + OPSLET_SEC_NONCE_SIZE, nonce_resp, OPSLET_SEC_NONCE_SIZE);
    opslet_sec_wipe(nonce_resp, sizeof(nonce_resp));

    if (opslet_sec_rec_seal_ex(opslet_sec_session_expected_ver_alg(sess),
                               (uint8_t) OPSLET_SEC_REC_AUTH_RESP, next_keys.sid, 0ULL,
                               sk, sk_len, tx_aad, tx_aad_len,
                               resp_payload, sizeof(resp_payload),
                               out_resp, out_resp_cap, out_resp_len) != 0) {
        opslet_sec_wipe(&next_keys, sizeof(next_keys));
        opslet_sec_wipe(resp_payload, sizeof(resp_payload));
        return -1;
    }
    opslet_sec_wipe(resp_payload, sizeof(resp_payload));

    sec_session_seen_init_record(sess, payload);

    if (activate_if_idle && !sess->active.active) {
        size_t i;
        sess->active = next_keys;
        memcpy(sess->active_nonce_init, payload, OPSLET_SEC_NONCE_SIZE);
        sess->has_active_nonce_init = true;
        for (i = 0u; i < OPSLET_SEC_PENDING_CAP; i++) {
            opslet_sec_wipe(&sess->pending[i], sizeof(sess->pending[i]));
            opslet_sec_wipe(sess->pending_nonce_init[i], sizeof(sess->pending_nonce_init[i]));
            sess->pending_expires_ms[i] = 0ULL;
        }
    } else {
        sess->pending[target_slot] = next_keys;
        memcpy(sess->pending_nonce_init[target_slot], payload, OPSLET_SEC_NONCE_SIZE);
        sess->pending_expires_ms[target_slot] = now_mono_ms + OPSLET_SEC_PENDING_TTL_MS;
    }
    opslet_sec_wipe(&next_keys, sizeof(next_keys));

    if (out_node_id != NULL && out_node_id_cap > 0) {
        size_t copy_len = ((size_t) nid_len < out_node_id_cap - 1u)
                              ? (size_t) nid_len
                              : (out_node_id_cap - 1u);
        if (copy_len > 0) {
            memcpy(out_node_id, nid_ptr, copy_len);
        }
        out_node_id[copy_len] = '\0';
    }
    return 0;
}

int opslet_sec_session_handle_resp_at(opslet_sec_session_t *sess,
                                      const char *sk, size_t sk_len,
                                      const char *rx_aad, size_t rx_aad_len,
                                      const char *channel_id, size_t channel_id_len,
                                      uint64_t now_mono_ms,
                                      const uint8_t *in_pkt, size_t in_len) {
    opslet_sec_rec_hdr_t hdr;
    const uint8_t *payload = NULL;
    size_t payload_len = 0;
    opslet_sec_keys_t next_keys;

    if (sess == NULL || !sess->hs_in_flight || sk == NULL || sk_len == 0 || in_pkt == NULL) {
        return -1;
    }
    if (!opslet_sec_rec_peek(in_pkt, in_len, &hdr, &payload, &payload_len)) {
        return -1;
    }
    if (hdr.ver_alg != opslet_sec_session_expected_ver_alg(sess)) {
        return -1;
    }
    if (hdr.flags != (uint8_t) OPSLET_SEC_REC_AUTH_RESP || hdr.sid == 0ULL || hdr.seq != 0ULL) {
        return -1;
    }
    if (payload_len != OPSLET_SEC_NONCE_SIZE * 2u) {
        return -1;
    }
    if (!opslet_sec_rec_verify_mac(in_pkt, in_len, sk, sk_len, rx_aad, rx_aad_len)) {
        return -1;
    }
    /* Verify echoed nonce_init */
    if (!opslet_sec_ct_equal(payload, sess->hs_nonce_init, OPSLET_SEC_NONCE_SIZE)) {
        return -1;
    }

    memset(&next_keys, 0, sizeof(next_keys));
    if (opslet_sec_derive_keys_ex(sk, sk_len, payload, payload + OPSLET_SEC_NONCE_SIZE,
                                  channel_id, channel_id_len, sess->encrypt,
                                  &next_keys.sid, next_keys.k_c2a, next_keys.k_a2c) != 0) {
        return -1;
    }
    if (next_keys.sid != hdr.sid) {
        opslet_sec_wipe(&next_keys, sizeof(next_keys));
        return -1;
    }
    next_keys.active = true;
    next_keys.tx_seq = 0ULL;

    /* Preserve previous active session as receive-only grace slot during rekey */
    if (sess->active.active) {
        sess->prev = sess->active;
        sess->prev_expires_ms = now_mono_ms + OPSLET_SEC_PENDING_TTL_MS;
    } else {
        opslet_sec_wipe(&sess->prev, sizeof(sess->prev));
        sess->prev_expires_ms = 0ULL;
    }
    sess->active = next_keys;
    memcpy(sess->active_nonce_init, sess->hs_nonce_init, OPSLET_SEC_NONCE_SIZE);
    sess->has_active_nonce_init = true;
    opslet_sec_wipe(&next_keys, sizeof(next_keys));
    {
        size_t i;
        for (i = 0u; i < OPSLET_SEC_PENDING_CAP; i++) {
            opslet_sec_wipe(&sess->pending[i], sizeof(sess->pending[i]));
            opslet_sec_wipe(sess->pending_nonce_init[i], sizeof(sess->pending_nonce_init[i]));
            sess->pending_expires_ms[i] = 0ULL;
        }
    }
    sess->hs_in_flight = false;
    opslet_sec_wipe(sess->hs_nonce_init, sizeof(sess->hs_nonce_init));
    return 0;
}

int opslet_sec_session_handle_resp(opslet_sec_session_t *sess,
                                   const char *sk, size_t sk_len,
                                   const char *rx_aad, size_t rx_aad_len,
                                   const char *channel_id, size_t channel_id_len,
                                   const uint8_t *in_pkt, size_t in_len) {
    return opslet_sec_session_handle_resp_at(sess, sk, sk_len, rx_aad, rx_aad_len,
                                             channel_id, channel_id_len,
                                             pal_time_ms(), in_pkt, in_len);
}

int opslet_sec_build_reset_ex(const char *sk, size_t sk_len,
                              const char *tx_aad, size_t tx_aad_len,
                              uint64_t unknown_sid,
                              bool encrypt,
                              uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    uint8_t nonce[OPSLET_SEC_NONCE_SIZE];
    int rc;

    if (out_len != NULL) {
        *out_len = 0u;
    }
    if (sk == NULL || sk_len == 0u || unknown_sid == 0u || out_buf == NULL ||
        out_len == NULL || out_cap < OPSLET_SEC_RESET_PKT_SIZE ||
        (tx_aad == NULL && tx_aad_len != 0u)) {
        return -1;
    }
    if (pal_random_bytes(nonce, sizeof(nonce)) != 0) {
        return -1;
    }
    rc = opslet_sec_rec_seal_ex(encrypt ? OPSLET_SEC_VER_ALG_AEAD : OPSLET_SEC_VER_ALG,
                                (uint8_t) OPSLET_SEC_REC_AUTH_RESET, unknown_sid, 0ULL,
                                sk, sk_len, tx_aad, tx_aad_len,
                                nonce, OPSLET_SEC_NONCE_SIZE,
                                out_buf, out_cap, out_len);
    opslet_sec_wipe(nonce, sizeof(nonce));
    return rc;
}

int opslet_sec_build_reset(const char *sk, size_t sk_len,
                           const char *tx_aad, size_t tx_aad_len,
                           uint64_t unknown_sid,
                           uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    return opslet_sec_build_reset_ex(sk, sk_len, tx_aad, tx_aad_len, unknown_sid,
                                     false, out_buf, out_cap, out_len);
}

bool opslet_sec_session_verify_reset(const opslet_sec_session_t *sess,
                                     const char *sk, size_t sk_len,
                                     const char *rx_aad, size_t rx_aad_len,
                                     const uint8_t *in_pkt, size_t in_len) {
    opslet_sec_rec_hdr_t hdr;
    const uint8_t *payload = NULL;
    size_t payload_len = 0;

    if (sess == NULL || !sess->active.active || sk == NULL || sk_len == 0 || in_pkt == NULL) {
        return false;
    }
    if (!opslet_sec_rec_peek(in_pkt, in_len, &hdr, &payload, &payload_len)) {
        return false;
    }
    if (hdr.ver_alg != opslet_sec_session_expected_ver_alg(sess) ||
        hdr.flags != (uint8_t) OPSLET_SEC_REC_AUTH_RESET ||
        hdr.seq != 0ULL || hdr.sid != sess->active.sid ||
        payload_len != OPSLET_SEC_NONCE_SIZE) {
        return false;
    }
    return opslet_sec_rec_verify_mac(in_pkt, in_len, sk, sk_len, rx_aad, rx_aad_len);
}

static void sec_make_data_aead_nonce(uint64_t seq, uint8_t out_nonce[OPSLET_SEC_AEAD_NONCE_SIZE]) {
    out_nonce[0] = 0u;
    out_nonce[1] = 0u;
    out_nonce[2] = 0u;
    out_nonce[3] = 0u;
    sec_put_u64be(out_nonce + 4u, seq);
}

int opslet_sec_session_wrap_data(opslet_sec_session_t *sess,
                                 uint8_t rec_type,
                                 const char *tx_aad, size_t tx_aad_len,
                                 const uint8_t *payload, size_t payload_len,
                                 uint8_t *out_buf, size_t out_cap, size_t *out_len,
                                 bool *out_need_rekey) {
    const uint8_t *tx_key;
    uint64_t next_seq;

    if (out_need_rekey != NULL) {
        *out_need_rekey = false;
    }
    if (out_len != NULL) {
        *out_len = 0u;
    }
    if (sess == NULL || !sess->active.active) {
        return -1;
    }
    if (rec_type != (uint8_t) OPSLET_SEC_REC_DATA_CTRL &&
        rec_type != (uint8_t) OPSLET_SEC_REC_DATA_FRAME) {
        return -1;
    }
    if (sess->active.tx_seq == UINT64_MAX) {
        return -1;
    }

    next_seq = sess->active.tx_seq + 1ULL;
    tx_key = sess->is_agent ? sess->active.k_a2c : sess->active.k_c2a;
    if (!sess->encrypt) {
        if (opslet_sec_rec_seal_ex(OPSLET_SEC_VER_ALG, rec_type, sess->active.sid, next_seq,
                                   tx_key, OPSLET_SEC_KEY_SIZE,
                                   tx_aad, tx_aad_len,
                                   payload, payload_len,
                                   out_buf, out_cap, out_len) != 0) {
            return -1;
        }
    } else {
        size_t total;
        uint8_t aad_len_be[2];
        uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE];

        if (out_buf == NULL || tx_aad_len > 0xFFFFu ||
            (tx_aad_len > 0u && tx_aad == NULL) ||
            (payload_len > 0u && payload == NULL) ||
            payload_len > SIZE_MAX - OPSLET_SEC_OVERHEAD) {
            return -1;
        }
        total = OPSLET_SEC_OVERHEAD + payload_len;
        if (out_cap < total) {
            return -1;
        }
        out_buf[0] = OPSLET_SEC_MAGIC0;
        out_buf[1] = OPSLET_SEC_MAGIC1;
        out_buf[2] = OPSLET_SEC_VER_ALG_AEAD;
        out_buf[3] = rec_type;
        sec_put_u64be(out_buf + 4u, sess->active.sid);
        sec_put_u64be(out_buf + 12u, next_seq);

        sec_put_u16be(aad_len_be, (uint16_t) tx_aad_len);
        sec_make_data_aead_nonce(next_seq, nonce);
        if (opslet_chacha20_poly1305_seal_parts(
                tx_key, nonce,
                aad_len_be, 2u,
                (const uint8_t *) tx_aad, tx_aad_len,
                out_buf, OPSLET_SEC_HDR_SIZE,
                payload, payload_len,
                out_buf + OPSLET_SEC_HDR_SIZE,
                out_buf + OPSLET_SEC_HDR_SIZE + payload_len) != 0) {
            opslet_sec_wipe(nonce, sizeof(nonce));
            return -1;
        }
        opslet_sec_wipe(nonce, sizeof(nonce));
        if (out_len != NULL) {
            *out_len = total;
        }
    }
    sess->active.tx_seq = next_seq;
    if (out_need_rekey != NULL && next_seq >= OPSLET_SEC_REKEY_SEQ) {
        *out_need_rekey = true;
    }
    return 0;
}

static bool sec_unwrap_verify_and_decrypt(bool encrypt,
                                          const uint8_t *rx_key,
                                          const char *rx_aad, size_t rx_aad_len,
                                          const uint8_t *in_pkt, size_t in_len,
                                          uint64_t seq,
                                          const uint8_t *payload, size_t payload_len,
                                          uint8_t *out_pt_buf, size_t out_pt_cap,
                                          const uint8_t **out_payload) {
    if (!encrypt) {
        if (!opslet_sec_rec_verify_mac(in_pkt, in_len, rx_key, OPSLET_SEC_KEY_SIZE,
                                       rx_aad, rx_aad_len)) {
            return false;
        }
        if (out_payload != NULL) {
            if (out_pt_buf != NULL && payload_len > 0u) {
                if (out_pt_cap < payload_len) {
                    return false;
                }
                memcpy(out_pt_buf, payload, payload_len);
                *out_payload = out_pt_buf;
            } else {
                *out_payload = payload;
            }
        }
        return true;
    } else {
        uint8_t aad_len_be[2];
        uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE];
        bool ok;

        if (rx_aad_len > 0xFFFFu || (rx_aad_len > 0u && rx_aad == NULL)) {
            return false;
        }
        if (payload_len > 0u && (out_pt_buf == NULL || out_pt_cap < payload_len)) {
            return false;
        }
        sec_put_u16be(aad_len_be, (uint16_t) rx_aad_len);
        sec_make_data_aead_nonce(seq, nonce);
        ok = opslet_chacha20_poly1305_open_parts(
            rx_key, nonce,
            aad_len_be, 2u,
            (const uint8_t *) rx_aad, rx_aad_len,
            in_pkt, OPSLET_SEC_HDR_SIZE,
            payload, payload_len,
            in_pkt + OPSLET_SEC_HDR_SIZE + payload_len,
            out_pt_buf);
        opslet_sec_wipe(nonce, sizeof(nonce));
        if (!ok) {
            return false;
        }
        if (out_payload != NULL) {
            *out_payload = (payload_len > 0u) ? out_pt_buf : payload;
        }
        return true;
    }
}

opslet_sec_unwrap_rc_t opslet_sec_session_unwrap_data_ex(
    opslet_sec_session_t *sess,
    const char *rx_aad, size_t rx_aad_len,
    uint64_t now_mono_ms,
    const uint8_t *in_pkt, size_t in_len,
    uint8_t *out_rec_type,
    uint8_t *out_pt_buf, size_t out_pt_cap,
    const uint8_t **out_payload, size_t *out_payload_len,
    uint64_t *out_sid) {

    opslet_sec_rec_hdr_t hdr;
    const uint8_t *payload = NULL;
    size_t payload_len = 0;

    if (out_rec_type != NULL) *out_rec_type = 0;
    if (out_payload != NULL) *out_payload = NULL;
    if (out_payload_len != NULL) *out_payload_len = 0;
    if (out_sid != NULL) *out_sid = 0;

    if (sess == NULL || in_pkt == NULL || in_len < OPSLET_SEC_OVERHEAD ||
        in_pkt[0] != OPSLET_SEC_MAGIC0 || in_pkt[1] != OPSLET_SEC_MAGIC1) {
        return OPSLET_SEC_UNWRAP_ERR;
    }
    if (in_pkt[3] != (uint8_t) OPSLET_SEC_REC_DATA_CTRL &&
        in_pkt[3] != (uint8_t) OPSLET_SEC_REC_DATA_FRAME) {
        return OPSLET_SEC_UNWRAP_ERR;
    }
    if (sec_get_u64be(in_pkt + 4u) == 0ULL || sec_get_u64be(in_pkt + 12u) == 0ULL) {
        return OPSLET_SEC_UNWRAP_ERR;
    }
    if (in_pkt[2] != opslet_sec_session_expected_ver_alg(sess)) {
        return OPSLET_SEC_UNWRAP_VER_MISMATCH;
    }
    if (!opslet_sec_rec_peek(in_pkt, in_len, &hdr, &payload, &payload_len)) {
        return OPSLET_SEC_UNWRAP_ERR;
    }
    if (out_sid != NULL) {
        *out_sid = hdr.sid;
    }

    /* Expire stale pending and prev slots */
    {
        size_t i;
        for (i = 0u; i < OPSLET_SEC_PENDING_CAP; i++) {
            if (sess->pending[i].active && sess->pending_expires_ms[i] <= now_mono_ms) {
                opslet_sec_wipe(&sess->pending[i], sizeof(sess->pending[i]));
                opslet_sec_wipe(sess->pending_nonce_init[i], sizeof(sess->pending_nonce_init[i]));
                sess->pending_expires_ms[i] = 0ULL;
            }
        }
    }
    if (sess->prev.active && sess->prev_expires_ms <= now_mono_ms) {
        opslet_sec_wipe(&sess->prev, sizeof(sess->prev));
        sess->prev_expires_ms = 0ULL;
    }

    /* Try pending slots first (promotes to active only on valid MAC/Tag + seq >= 1) */
    {
        size_t i;
        for (i = 0u; i < OPSLET_SEC_PENDING_CAP; i++) {
            if (sess->pending[i].active && hdr.sid == sess->pending[i].sid) {
                const uint8_t *rx_key = sess->is_agent ? sess->pending[i].k_c2a : sess->pending[i].k_a2c;
                size_t j;
                if (!opslet_sec_win_check(&sess->pending[i].rx_win, hdr.seq)) {
                    return OPSLET_SEC_UNWRAP_ERR;
                }
                if (!sec_unwrap_verify_and_decrypt(sess->encrypt, rx_key, rx_aad, rx_aad_len,
                                                   in_pkt, in_len, hdr.seq, payload, payload_len,
                                                   out_pt_buf, out_pt_cap, out_payload)) {
                    return OPSLET_SEC_UNWRAP_ERR;
                }
                opslet_sec_win_accept(&sess->pending[i].rx_win, hdr.seq);
                if (sess->active.active) {
                    sess->prev = sess->active;
                    sess->prev_expires_ms = now_mono_ms + OPSLET_SEC_PENDING_TTL_MS;
                } else {
                    opslet_sec_wipe(&sess->prev, sizeof(sess->prev));
                    sess->prev_expires_ms = 0ULL;
                }
                sess->active = sess->pending[i];
                memcpy(sess->active_nonce_init, sess->pending_nonce_init[i], OPSLET_SEC_NONCE_SIZE);
                sess->has_active_nonce_init = true;
                for (j = 0u; j < OPSLET_SEC_PENDING_CAP; j++) {
                    opslet_sec_wipe(&sess->pending[j], sizeof(sess->pending[j]));
                    opslet_sec_wipe(sess->pending_nonce_init[j], sizeof(sess->pending_nonce_init[j]));
                    sess->pending_expires_ms[j] = 0ULL;
                }
                if (out_rec_type != NULL) *out_rec_type = hdr.flags;
                if (out_payload_len != NULL) *out_payload_len = payload_len;
                return OPSLET_SEC_UNWRAP_OK;
            }
        }
    }

    /* Try active session */
    if (sess->active.active && hdr.sid == sess->active.sid) {
        const uint8_t *rx_key = sess->is_agent ? sess->active.k_c2a : sess->active.k_a2c;
        if (!opslet_sec_win_check(&sess->active.rx_win, hdr.seq)) {
            return OPSLET_SEC_UNWRAP_ERR;
        }
        if (!sec_unwrap_verify_and_decrypt(sess->encrypt, rx_key, rx_aad, rx_aad_len,
                                           in_pkt, in_len, hdr.seq, payload, payload_len,
                                           out_pt_buf, out_pt_cap, out_payload)) {
            return OPSLET_SEC_UNWRAP_ERR;
        }
        opslet_sec_win_accept(&sess->active.rx_win, hdr.seq);
        if (out_rec_type != NULL) *out_rec_type = hdr.flags;
        if (out_payload_len != NULL) *out_payload_len = payload_len;
        return OPSLET_SEC_UNWRAP_OK;
    }

    /* Try receive-only previous session grace slot during rekey */
    if (sess->prev.active && hdr.sid == sess->prev.sid) {
        const uint8_t *rx_key = sess->is_agent ? sess->prev.k_c2a : sess->prev.k_a2c;
        if (!opslet_sec_win_check(&sess->prev.rx_win, hdr.seq)) {
            return OPSLET_SEC_UNWRAP_ERR;
        }
        if (!sec_unwrap_verify_and_decrypt(sess->encrypt, rx_key, rx_aad, rx_aad_len,
                                           in_pkt, in_len, hdr.seq, payload, payload_len,
                                           out_pt_buf, out_pt_cap, out_payload)) {
            return OPSLET_SEC_UNWRAP_ERR;
        }
        opslet_sec_win_accept(&sess->prev.rx_win, hdr.seq);
        if (out_rec_type != NULL) *out_rec_type = hdr.flags;
        if (out_payload_len != NULL) *out_payload_len = payload_len;
        return OPSLET_SEC_UNWRAP_OK;
    }

    return OPSLET_SEC_UNWRAP_UNKNOWN_SID;
}

opslet_sec_unwrap_rc_t opslet_sec_session_unwrap_data(
    opslet_sec_session_t *sess,
    const char *rx_aad, size_t rx_aad_len,
    uint64_t now_mono_ms,
    const uint8_t *in_pkt, size_t in_len,
    uint8_t *out_rec_type,
    const uint8_t **out_payload, size_t *out_payload_len,
    uint64_t *out_sid) {
    return opslet_sec_session_unwrap_data_ex(
        sess, rx_aad, rx_aad_len, now_mono_ms, in_pkt, in_len,
        out_rec_type, NULL, 0u, out_payload, out_payload_len, out_sid);
}

/* =========================================================================
 * MQTT Encrypted Status / LWT (ver_alg=0x12, flags=0x06, ChaCha20-Poly1305)
 * ========================================================================= */

static int sec_mqtt_status_derive(const char *sk, size_t sk_len,
                                  const char *status_topic, size_t status_topic_len,
                                  const uint8_t salt[OPSLET_SEC_NONCE_SIZE],
                                  uint8_t out_key[OPSLET_SEC_KEY_SIZE],
                                  uint8_t out_nonce[OPSLET_SEC_AEAD_NONCE_SIZE]) {
    uint8_t prk[OPSLET_SEC_HMAC_SIZE];
    uint8_t info[512];
    uint8_t okm[OPSLET_SEC_KEY_SIZE + OPSLET_SEC_AEAD_NONCE_SIZE];
    const char *prefix = "opslet-mqtt-status-v1-aead|";
    const size_t prefix_len = 27u;

    if (sk == NULL || sk_len == 0u || status_topic == NULL || status_topic_len == 0u ||
        salt == NULL || prefix_len + status_topic_len > sizeof(info)) {
        return -1;
    }
    opslet_sec_hkdf_extract(salt, OPSLET_SEC_NONCE_SIZE, (const uint8_t *) sk, sk_len, prk);
    memcpy(info, prefix, prefix_len);
    memcpy(info + prefix_len, status_topic, status_topic_len);
    if (opslet_sec_hkdf_expand(prk, info, prefix_len + status_topic_len, okm, sizeof(okm)) != 0) {
        opslet_sec_wipe(prk, sizeof(prk));
        return -1;
    }
    memcpy(out_key, okm, OPSLET_SEC_KEY_SIZE);
    memcpy(out_nonce, okm + OPSLET_SEC_KEY_SIZE, OPSLET_SEC_AEAD_NONCE_SIZE);
    opslet_sec_wipe(prk, sizeof(prk));
    opslet_sec_wipe(okm, sizeof(okm));
    return 0;
}

int opslet_sec_mqtt_status_seal_with_salt(const char *sk, size_t sk_len,
                                          const char *status_topic, size_t status_topic_len,
                                          const uint8_t salt[OPSLET_SEC_NONCE_SIZE],
                                          const uint8_t *plaintext, size_t plaintext_len,
                                          uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    uint8_t key[OPSLET_SEC_KEY_SIZE];
    uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE];
    uint8_t ctx_aad[512];
    uint8_t aad_len_be[2];
    const char *aad_pfx = "mqtt:status:";
    const size_t aad_pfx_len = 12u;
    size_t ctx_aad_len;
    size_t total;
    int rc;

    if (out_len != NULL) {
        *out_len = 0u;
    }
    if (sk == NULL || sk_len == 0u || status_topic == NULL || status_topic_len == 0u ||
        salt == NULL || plaintext == NULL || plaintext_len == 0u || out_buf == NULL) {
        return -1;
    }
    if (plaintext_len > OPSLET_SEC_STATUS_MAX_SIZE - OPSLET_SEC_OVERHEAD) {
        return -1;
    }
    total = OPSLET_SEC_OVERHEAD + plaintext_len;
    if (out_cap < total || aad_pfx_len + status_topic_len > sizeof(ctx_aad)) {
        return -1;
    }
    if (sec_mqtt_status_derive(sk, sk_len, status_topic, status_topic_len, salt, key, nonce) != 0) {
        return -1;
    }

    out_buf[0] = OPSLET_SEC_MAGIC0;
    out_buf[1] = OPSLET_SEC_MAGIC1;
    out_buf[2] = OPSLET_SEC_VER_ALG_AEAD;
    out_buf[3] = (uint8_t) OPSLET_SEC_REC_STATUS;
    memcpy(out_buf + 4u, salt, OPSLET_SEC_NONCE_SIZE);

    ctx_aad_len = aad_pfx_len + status_topic_len;
    memcpy(ctx_aad, aad_pfx, aad_pfx_len);
    memcpy(ctx_aad + aad_pfx_len, status_topic, status_topic_len);
    sec_put_u16be(aad_len_be, (uint16_t) ctx_aad_len);

    rc = opslet_chacha20_poly1305_seal_parts(
        key, nonce,
        aad_len_be, 2u,
        ctx_aad, ctx_aad_len,
        out_buf, OPSLET_SEC_HDR_SIZE,
        plaintext, plaintext_len,
        out_buf + OPSLET_SEC_HDR_SIZE,
        out_buf + OPSLET_SEC_HDR_SIZE + plaintext_len);
    opslet_sec_wipe(key, sizeof(key));
    opslet_sec_wipe(nonce, sizeof(nonce));
    if (rc != 0) {
        return -1;
    }
    if (out_len != NULL) {
        *out_len = total;
    }
    return 0;
}

int opslet_sec_mqtt_status_seal(const char *sk, size_t sk_len,
                                const char *status_topic, size_t status_topic_len,
                                const uint8_t *plaintext, size_t plaintext_len,
                                uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    uint8_t salt[OPSLET_SEC_NONCE_SIZE];
    int rc;

    if (out_len != NULL) {
        *out_len = 0u;
    }
    if (pal_random_bytes(salt, sizeof(salt)) != 0) {
        return -1;
    }
    rc = opslet_sec_mqtt_status_seal_with_salt(sk, sk_len, status_topic, status_topic_len,
                                               salt, plaintext, plaintext_len,
                                               out_buf, out_cap, out_len);
    opslet_sec_wipe(salt, sizeof(salt));
    return rc;
}

bool opslet_sec_mqtt_status_open(const char *sk, size_t sk_len,
                                 const char *status_topic, size_t status_topic_len,
                                 const uint8_t *in_pkt, size_t in_len,
                                 uint8_t *out_pt, size_t out_pt_cap, size_t *out_pt_len) {
    uint8_t key[OPSLET_SEC_KEY_SIZE];
    uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE];
    uint8_t ctx_aad[512];
    uint8_t aad_len_be[2];
    const char *aad_pfx = "mqtt:status:";
    const size_t aad_pfx_len = 12u;
    size_t ctx_aad_len;
    size_t pt_len;
    bool ok;

    if (out_pt_len != NULL) {
        *out_pt_len = 0u;
    }
    if (sk == NULL || sk_len == 0u || status_topic == NULL || status_topic_len == 0u ||
        in_pkt == NULL || out_pt == NULL) {
        return false;
    }
    if (in_len < OPSLET_SEC_STATUS_MIN_SIZE || in_len > OPSLET_SEC_STATUS_MAX_SIZE) {
        return false;
    }
    if (in_pkt[0] != OPSLET_SEC_MAGIC0 || in_pkt[1] != OPSLET_SEC_MAGIC1 ||
        in_pkt[2] != OPSLET_SEC_VER_ALG_AEAD || in_pkt[3] != (uint8_t) OPSLET_SEC_REC_STATUS) {
        return false;
    }
    pt_len = in_len - OPSLET_SEC_OVERHEAD;
    if (out_pt_cap < pt_len || aad_pfx_len + status_topic_len > sizeof(ctx_aad)) {
        return false;
    }
    if (sec_mqtt_status_derive(sk, sk_len, status_topic, status_topic_len,
                               in_pkt + 4u, key, nonce) != 0) {
        return false;
    }

    ctx_aad_len = aad_pfx_len + status_topic_len;
    memcpy(ctx_aad, aad_pfx, aad_pfx_len);
    memcpy(ctx_aad + aad_pfx_len, status_topic, status_topic_len);
    sec_put_u16be(aad_len_be, (uint16_t) ctx_aad_len);

    ok = opslet_chacha20_poly1305_open_parts(
        key, nonce,
        aad_len_be, 2u,
        ctx_aad, ctx_aad_len,
        in_pkt, OPSLET_SEC_HDR_SIZE,
        in_pkt + OPSLET_SEC_HDR_SIZE, pt_len,
        in_pkt + OPSLET_SEC_HDR_SIZE + pt_len,
        out_pt);
    opslet_sec_wipe(key, sizeof(key));
    opslet_sec_wipe(nonce, sizeof(nonce));
    if (!ok) {
        return false;
    }
    if (out_pt_len != NULL) {
        *out_pt_len = pt_len;
    }
    return true;
}
