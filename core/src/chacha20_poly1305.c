/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 ZhangTianJie <ztj1993@gmail.com> */

/* Portable, endian-safe RFC 8439 ChaCha20 & ChaCha20-Poly1305 implementation.
 * Uses explicit byte-shift loads/stores and 5x26-bit limb Poly1305 arithmetic
 * (no unaligned accesses, no __uint128_t, constant-time tag verification). */

#include "opslet/sec.h"

#include <string.h>

static inline uint32_t cc_load32_le(const uint8_t *p) {
    return ((uint32_t) p[0]) |
           ((uint32_t) p[1] << 8) |
           ((uint32_t) p[2] << 16) |
           ((uint32_t) p[3] << 24);
}

static inline void cc_store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v & 0xFFu);
    p[1] = (uint8_t) ((v >> 8) & 0xFFu);
    p[2] = (uint8_t) ((v >> 16) & 0xFFu);
    p[3] = (uint8_t) ((v >> 24) & 0xFFu);
}

static inline void cc_store64_le(uint8_t *p, uint64_t v) {
    cc_store32_le(p, (uint32_t) (v & 0xFFFFFFFFULL));
    cc_store32_le(p + 4, (uint32_t) ((v >> 32) & 0xFFFFFFFFULL));
}

static inline uint32_t cc_rotl32(uint32_t v, unsigned int n) {
    return (v << n) | (v >> (32u - n));
}

#define CC_QR(a, b, c, d)          \
    do {                           \
        a += b; d ^= a; d = cc_rotl32(d, 16u); \
        c += d; b ^= c; b = cc_rotl32(b, 12u); \
        a += b; d ^= a; d = cc_rotl32(d, 8u);  \
        c += d; b ^= c; b = cc_rotl32(b, 7u);  \
    } while (0)

static void chacha20_block(const uint32_t state[16], uint8_t out[OPSLET_SEC_CHACHA20_BLOCK_SIZE]) {
    uint32_t x[16];
    int i;

    memcpy(x, state, sizeof(x));
    for (i = 0; i < 10; i++) {
        /* Column rounds */
        CC_QR(x[0], x[4], x[8],  x[12]);
        CC_QR(x[1], x[5], x[9],  x[13]);
        CC_QR(x[2], x[6], x[10], x[14]);
        CC_QR(x[3], x[7], x[11], x[15]);
        /* Diagonal rounds */
        CC_QR(x[0], x[5], x[10], x[15]);
        CC_QR(x[1], x[6], x[11], x[12]);
        CC_QR(x[2], x[7], x[8],  x[13]);
        CC_QR(x[3], x[4], x[9],  x[14]);
    }
    for (i = 0; i < 16; i++) {
        cc_store32_le(out + (size_t) i * 4u, x[i] + state[i]);
    }
    opslet_sec_wipe(x, sizeof(x));
}

void opslet_chacha20_init(opslet_chacha20_ctx_t *ctx,
                          const uint8_t key[OPSLET_SEC_KEY_SIZE],
                          const uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE],
                          uint32_t initial_counter) {
    if (ctx == NULL) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
    if (key == NULL || nonce == NULL) {
        ctx->failed = true;
        return;
    }
    ctx->state[0]  = 0x61707865u;
    ctx->state[1]  = 0x3320646eu;
    ctx->state[2]  = 0x79622d32u;
    ctx->state[3]  = 0x6b206574u;
    ctx->state[4]  = cc_load32_le(key + 0u);
    ctx->state[5]  = cc_load32_le(key + 4u);
    ctx->state[6]  = cc_load32_le(key + 8u);
    ctx->state[7]  = cc_load32_le(key + 12u);
    ctx->state[8]  = cc_load32_le(key + 16u);
    ctx->state[9]  = cc_load32_le(key + 20u);
    ctx->state[10] = cc_load32_le(key + 24u);
    ctx->state[11] = cc_load32_le(key + 28u);
    ctx->state[12] = initial_counter;
    ctx->state[13] = cc_load32_le(nonce + 0u);
    ctx->state[14] = cc_load32_le(nonce + 4u);
    ctx->state[15] = cc_load32_le(nonce + 8u);
    ctx->buf_pos = OPSLET_SEC_CHACHA20_BLOCK_SIZE;
    ctx->total_bytes = 0ULL;
    ctx->max_bytes = (0x100000000ULL - (uint64_t) initial_counter) *
                     (uint64_t) OPSLET_SEC_CHACHA20_BLOCK_SIZE;
    ctx->failed = false;
}

int opslet_chacha20_update(opslet_chacha20_ctx_t *ctx,
                           const uint8_t *in, uint8_t *out, size_t len) {
    size_t i = 0u;

    if (ctx == NULL || ctx->failed) {
        return -1;
    }
    if (len == 0u) {
        return 0;
    }
    if (in == NULL || out == NULL) {
        ctx->failed = true;
        return -1;
    }
    if ((uint64_t) len > ctx->max_bytes - ctx->total_bytes) {
        ctx->failed = true;
        return -1;
    }

    while (i < len) {
        size_t avail;
        size_t take;
        size_t j;

        if (ctx->buf_pos >= OPSLET_SEC_CHACHA20_BLOCK_SIZE) {
            chacha20_block(ctx->state, ctx->keystream);
            ctx->state[12] += 1u;
            ctx->buf_pos = 0u;
        }
        avail = OPSLET_SEC_CHACHA20_BLOCK_SIZE - ctx->buf_pos;
        take = len - i;
        if (take > avail) {
            take = avail;
        }
        for (j = 0u; j < take; j++) {
            out[i + j] = (uint8_t) (in[i + j] ^ ctx->keystream[ctx->buf_pos + j]);
        }
        ctx->buf_pos += take;
        i += take;
    }
    ctx->total_bytes += (uint64_t) len;
    return 0;
}

void opslet_chacha20_wipe(opslet_chacha20_ctx_t *ctx) {
    if (ctx != NULL) {
        opslet_sec_wipe(ctx, sizeof(*ctx));
    }
}

/* =========================================================================
 * Poly1305 (RFC 8439, 5 x 26-bit limbs, Donna-32)
 * ========================================================================= */

typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t  buf[16];
    size_t   buf_len;
} poly1305_ctx_t;

static void poly1305_init(poly1305_ctx_t *st, const uint8_t key[32]) {
    memset(st, 0, sizeof(*st));
    st->r[0] = (cc_load32_le(key + 0u)       ) & 0x3ffffffu;
    st->r[1] = (cc_load32_le(key + 3u)  >> 2 ) & 0x3ffff03u;
    st->r[2] = (cc_load32_le(key + 6u)  >> 4 ) & 0x3ffc0ffu;
    st->r[3] = (cc_load32_le(key + 9u)  >> 6 ) & 0x3f03fffu;
    st->r[4] = (cc_load32_le(key + 12u) >> 8 ) & 0x00fffffu;

    st->pad[0] = cc_load32_le(key + 16u);
    st->pad[1] = cc_load32_le(key + 20u);
    st->pad[2] = cc_load32_le(key + 24u);
    st->pad[3] = cc_load32_le(key + 28u);
}

static void poly1305_blocks(poly1305_ctx_t *st, const uint8_t *m, size_t bytes, bool is_final) {
    const uint32_t hibit = is_final ? 0u : (1u << 24);
    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    uint32_t s1 = r1 * 5u, s2 = r2 * 5u, s3 = r3 * 5u, s4 = r4 * 5u;
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];

    while (bytes >= 16u) {
        uint64_t d0, d1, d2, d3, d4;
        uint32_t c;

        h0 += (cc_load32_le(m + 0u)       ) & 0x3ffffffu;
        h1 += (cc_load32_le(m + 3u)  >> 2 ) & 0x3ffffffu;
        h2 += (cc_load32_le(m + 6u)  >> 4 ) & 0x3ffffffu;
        h3 += (cc_load32_le(m + 9u)  >> 6 ) & 0x3ffffffu;
        h4 += (cc_load32_le(m + 12u) >> 8 ) | hibit;

        d0 = ((uint64_t) h0 * r0) + ((uint64_t) h1 * s4) + ((uint64_t) h2 * s3) +
             ((uint64_t) h3 * s2) + ((uint64_t) h4 * s1);
        d1 = ((uint64_t) h0 * r1) + ((uint64_t) h1 * r0) + ((uint64_t) h2 * s4) +
             ((uint64_t) h3 * s3) + ((uint64_t) h4 * s2);
        d2 = ((uint64_t) h0 * r2) + ((uint64_t) h1 * r1) + ((uint64_t) h2 * r0) +
             ((uint64_t) h3 * s4) + ((uint64_t) h4 * s3);
        d3 = ((uint64_t) h0 * r3) + ((uint64_t) h1 * r2) + ((uint64_t) h2 * r1) +
             ((uint64_t) h3 * r0) + ((uint64_t) h4 * s4);
        d4 = ((uint64_t) h0 * r4) + ((uint64_t) h1 * r3) + ((uint64_t) h2 * r2) +
             ((uint64_t) h3 * r1) + ((uint64_t) h4 * r0);

        c = (uint32_t) (d0 >> 26); h0 = (uint32_t) d0 & 0x3ffffffu;
        d1 += c; c = (uint32_t) (d1 >> 26); h1 = (uint32_t) d1 & 0x3ffffffu;
        d2 += c; c = (uint32_t) (d2 >> 26); h2 = (uint32_t) d2 & 0x3ffffffu;
        d3 += c; c = (uint32_t) (d3 >> 26); h3 = (uint32_t) d3 & 0x3ffffffu;
        d4 += c; c = (uint32_t) (d4 >> 26); h4 = (uint32_t) d4 & 0x3ffffffu;
        h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu;
        h1 += c;

        m += 16u;
        bytes -= 16u;
    }

    st->h[0] = h0;
    st->h[1] = h1;
    st->h[2] = h2;
    st->h[3] = h3;
    st->h[4] = h4;
}

static void poly1305_update(poly1305_ctx_t *st, const uint8_t *m, size_t bytes) {
    if (bytes == 0u || m == NULL) {
        return;
    }
    if (st->buf_len > 0u) {
        size_t want = 16u - st->buf_len;
        if (want > bytes) {
            want = bytes;
        }
        memcpy(st->buf + st->buf_len, m, want);
        st->buf_len += want;
        m += want;
        bytes -= want;
        if (st->buf_len == 16u) {
            poly1305_blocks(st, st->buf, 16u, false);
            st->buf_len = 0u;
        }
    }
    if (bytes >= 16u) {
        size_t full = bytes & ~(size_t) 15u;
        poly1305_blocks(st, m, full, false);
        m += full;
        bytes -= full;
    }
    if (bytes > 0u) {
        memcpy(st->buf, m, bytes);
        st->buf_len = bytes;
    }
}

static void poly1305_pad16(poly1305_ctx_t *st, size_t section_len) {
    static const uint8_t zeros[16] = {0};
    size_t rem = section_len & 15u;
    if (rem != 0u) {
        poly1305_update(st, zeros, 16u - rem);
    }
}

static void poly1305_finish(poly1305_ctx_t *st, uint8_t mac[OPSLET_SEC_MAC_SIZE]) {
    uint32_t h0, h1, h2, h3, h4, c;
    uint32_t g0, g1, g2, g3, g4;
    uint32_t mask;
    uint64_t f;

    if (st->buf_len > 0u) {
        st->buf[st->buf_len++] = 1u;
        while (st->buf_len < 16u) {
            st->buf[st->buf_len++] = 0u;
        }
        poly1305_blocks(st, st->buf, 16u, true);
    }

    h0 = st->h[0];
    h1 = st->h[1];
    h2 = st->h[2];
    h3 = st->h[3];
    h4 = st->h[4];

    c = h1 >> 26; h1 &= 0x3ffffffu;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffffu;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffffu;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffffu;
    h0 += c * 5u; c = h0 >> 26; h0 &= 0x3ffffffu;
    h1 += c;

    g0 = h0 + 5u; c = g0 >> 26; g0 &= 0x3ffffffu;
    g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffu;
    g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffu;
    g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffu;
    g4 = h4 + c - (1u << 26);

    mask = (g4 >> 31) - 1u;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = ((h0      ) | (h1 << 26)) & 0xffffffffu;
    h1 = ((h1 >>  6) | (h2 << 20)) & 0xffffffffu;
    h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffffu;
    h3 = ((h3 >> 18) | (h4 <<  8)) & 0xffffffffu;

    f = (uint64_t) h0 + st->pad[0];               h0 = (uint32_t) f;
    f = (uint64_t) h1 + st->pad[1] + (f >> 32);   h1 = (uint32_t) f;
    f = (uint64_t) h2 + st->pad[2] + (f >> 32);   h2 = (uint32_t) f;
    f = (uint64_t) h3 + st->pad[3] + (f >> 32);   h3 = (uint32_t) f;

    cc_store32_le(mac + 0u,  h0);
    cc_store32_le(mac + 4u,  h1);
    cc_store32_le(mac + 8u,  h2);
    cc_store32_le(mac + 12u, h3);

    opslet_sec_wipe(st, sizeof(*st));
}

static void aead_compute_tag_parts(const uint8_t key[OPSLET_SEC_KEY_SIZE],
                                   const uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE],
                                   const uint8_t *aad1, size_t aad1_len,
                                   const uint8_t *aad2, size_t aad2_len,
                                   const uint8_t *aad3, size_t aad3_len,
                                   const uint8_t *ct, size_t ct_len,
                                   uint8_t out_tag[OPSLET_SEC_MAC_SIZE]) {
    opslet_chacha20_ctx_t cc;
    uint8_t otk[OPSLET_SEC_CHACHA20_BLOCK_SIZE];
    poly1305_ctx_t poly;
    uint8_t lens[16];
    size_t total_aad = aad1_len + aad2_len + aad3_len;

    opslet_chacha20_init(&cc, key, nonce, 0u);
    chacha20_block(cc.state, otk);
    opslet_chacha20_wipe(&cc);

    poly1305_init(&poly, otk);
    opslet_sec_wipe(otk, sizeof(otk));

    if (aad1 != NULL && aad1_len > 0u) {
        poly1305_update(&poly, aad1, aad1_len);
    }
    if (aad2 != NULL && aad2_len > 0u) {
        poly1305_update(&poly, aad2, aad2_len);
    }
    if (aad3 != NULL && aad3_len > 0u) {
        poly1305_update(&poly, aad3, aad3_len);
    }
    poly1305_pad16(&poly, total_aad);

    if (ct != NULL && ct_len > 0u) {
        poly1305_update(&poly, ct, ct_len);
    }
    poly1305_pad16(&poly, ct_len);

    cc_store64_le(lens, (uint64_t) total_aad);
    cc_store64_le(lens + 8u, (uint64_t) ct_len);
    poly1305_update(&poly, lens, sizeof(lens));
    poly1305_finish(&poly, out_tag);
}

int opslet_chacha20_poly1305_seal_parts(const uint8_t key[OPSLET_SEC_KEY_SIZE],
                                        const uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE],
                                        const uint8_t *aad1, size_t aad1_len,
                                        const uint8_t *aad2, size_t aad2_len,
                                        const uint8_t *aad3, size_t aad3_len,
                                        const uint8_t *pt, size_t pt_len,
                                        uint8_t *out_ct,
                                        uint8_t out_tag[OPSLET_SEC_MAC_SIZE]) {
    opslet_chacha20_ctx_t cc;

    if (key == NULL || nonce == NULL || out_tag == NULL) {
        return -1;
    }
    if (pt_len > 0u && (pt == NULL || out_ct == NULL)) {
        return -1;
    }
    if ((aad1_len > 0u && aad1 == NULL) ||
        (aad2_len > 0u && aad2 == NULL) ||
        (aad3_len > 0u && aad3 == NULL)) {
        return -1;
    }
    if (aad1_len > SIZE_MAX - aad2_len || (aad1_len + aad2_len) > SIZE_MAX - aad3_len) {
        return -1;
    }

    opslet_chacha20_init(&cc, key, nonce, 1u);
    if (opslet_chacha20_update(&cc, pt, out_ct, pt_len) != 0) {
        opslet_chacha20_wipe(&cc);
        return -1;
    }
    opslet_chacha20_wipe(&cc);

    aead_compute_tag_parts(key, nonce, aad1, aad1_len, aad2, aad2_len, aad3, aad3_len,
                           out_ct, pt_len, out_tag);
    return 0;
}

bool opslet_chacha20_poly1305_open_parts(const uint8_t key[OPSLET_SEC_KEY_SIZE],
                                         const uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE],
                                         const uint8_t *aad1, size_t aad1_len,
                                         const uint8_t *aad2, size_t aad2_len,
                                         const uint8_t *aad3, size_t aad3_len,
                                         const uint8_t *ct, size_t ct_len,
                                         const uint8_t tag[OPSLET_SEC_MAC_SIZE],
                                         uint8_t *out_pt) {
    uint8_t expected[OPSLET_SEC_MAC_SIZE];
    opslet_chacha20_ctx_t cc;
    bool tag_ok;

    if (key == NULL || nonce == NULL || tag == NULL) {
        return false;
    }
    if (ct_len > 0u && (ct == NULL || out_pt == NULL)) {
        return false;
    }
    if ((aad1_len > 0u && aad1 == NULL) ||
        (aad2_len > 0u && aad2 == NULL) ||
        (aad3_len > 0u && aad3 == NULL)) {
        return false;
    }
    if (aad1_len > SIZE_MAX - aad2_len || (aad1_len + aad2_len) > SIZE_MAX - aad3_len) {
        return false;
    }
    if ((uint64_t) ct_len > (0x100000000ULL - 1ULL) * 64ULL) {
        return false;
    }

    /* Verify Poly1305 tag BEFORE decrypting any plaintext bytes */
    aead_compute_tag_parts(key, nonce, aad1, aad1_len, aad2, aad2_len, aad3, aad3_len,
                           ct, ct_len, expected);
    tag_ok = opslet_sec_ct_equal(expected, tag, OPSLET_SEC_MAC_SIZE);
    opslet_sec_wipe(expected, sizeof(expected));
    if (!tag_ok) {
        return false;
    }

    opslet_chacha20_init(&cc, key, nonce, 1u);
    if (opslet_chacha20_update(&cc, ct, out_pt, ct_len) != 0) {
        opslet_chacha20_wipe(&cc);
        if (ct_len > 0u) {
            opslet_sec_wipe(out_pt, ct_len);
        }
        return false;
    }
    opslet_chacha20_wipe(&cc);
    return true;
}

int opslet_chacha20_poly1305_seal(const uint8_t key[OPSLET_SEC_KEY_SIZE],
                                  const uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE],
                                  const uint8_t *aad, size_t aad_len,
                                  const uint8_t *pt, size_t pt_len,
                                  uint8_t *out_ct,
                                  uint8_t out_tag[OPSLET_SEC_MAC_SIZE]) {
    return opslet_chacha20_poly1305_seal_parts(key, nonce, aad, aad_len, NULL, 0u, NULL, 0u,
                                               pt, pt_len, out_ct, out_tag);
}

bool opslet_chacha20_poly1305_open(const uint8_t key[OPSLET_SEC_KEY_SIZE],
                                   const uint8_t nonce[OPSLET_SEC_AEAD_NONCE_SIZE],
                                   const uint8_t *aad, size_t aad_len,
                                   const uint8_t *ct, size_t ct_len,
                                   const uint8_t tag[OPSLET_SEC_MAC_SIZE],
                                   uint8_t *out_pt) {
    return opslet_chacha20_poly1305_open_parts(key, nonce, aad, aad_len, NULL, 0u, NULL, 0u,
                                               ct, ct_len, tag, out_pt);
}
